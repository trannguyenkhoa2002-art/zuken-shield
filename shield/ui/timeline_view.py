"""Dòng thời gian điều tra — THUẦN, không chạm Qt (xem docs/LOG_ARCHITECTURE_V2.md §10).

Đọc theo chiều sự việc đã xảy ra một tập event CÓ GIỚI HẠN, lấy qua đúng
đường tìm kiếm đã có (`expert_search_events`), và nói rõ từng dòng đứng đó VÌ
SAO:

- `incident`        — incident đang xem có tham chiếu bằng chứng ĐÃ LƯU tới
                      event này (`incident_refs`). Đây là quan hệ đã chứng minh.
- `anchor`          — event người dùng bắt đầu từ đó.
- `unknown`         — nằm gần về thời gian; KHÔNG kiểm được incident có tham
                      chiếu nó hay không. Vắng mặt trong kết quả tìm kiếm liên
                      kết TRƯỚC ĐÓ không chứng minh gì: tham chiếu có thể được
                      thêm sau truy vấn đó (S3-R1). Không có nhãn "không tham
                      chiếu" nào.
- `time_only`       — nằm gần event gốc về thời gian; không có incident nào
                      đang được xét, nên không có quan hệ nào được nêu.

Gần nhau về thời gian KHÔNG phải quan hệ nhân quả. Không có trường nào ở đây
suy ra nguyên nhân, mức rủi ro hay event "bị thiếu".
"""

from __future__ import annotations

import math
import time

from shield.ui.evidence_view import (
    DISPLAY_BUDGET,
    SEARCH_COMPLETE,
    SEARCH_ERROR,
    SEARCH_IDLE,
    SEARCH_PENDING,
    EvidenceSearchSession,
)

LINK_INCIDENT = "incident"
LINK_ANCHOR = "anchor"
LINK_UNKNOWN = "unknown"
LINK_TIME_ONLY = "time_only"
LINKS = (LINK_INCIDENT, LINK_ANCHOR, LINK_UNKNOWN, LINK_TIME_ONLY)

TARGET_NONE = "none"
TARGET_INCIDENT = "incident"
TARGET_EVENT = "event"

# Trần của MỘT dòng thời gian: đúng ngân sách hiển thị lịch sử đã có.
TIMELINE_BUDGET = DISPLAY_BUDGET
# Agent tự trần mỗi trang ở 500 (`EvidenceQueries.MAX_LIMIT`), và tham chiếu
# bằng chứng của một incident cũng bị xét tối đa 500 cái — nên MỘT trang đủ
# chứa mọi event liên kết nằm trong cửa sổ.
LINKED_PAGE = 500
NEARBY_PAGE = 100
# Cửa sổ tìm event liên kết quanh incident: [first_seen − đệm, last_seen + đệm].
# Đệm vì bằng chứng thường xảy ra TRƯỚC alert đầu tiên một chút.
INCIDENT_PAD_S = 3600
# Trần cửa sổ của `search_events` (7 ngày) — vượt thì agent từ chối.
MAX_WINDOW_S = 7 * 86400
# Nửa bề rộng cửa sổ "event xung quanh", do người dùng chọn.
NEARBY_WINDOWS = (60, 300, 900, 3600)
# Mốc thời gian DÙNG ĐƯỢC: giây POSIX CÓ DẤU trong
# [0001-01-01 00:00:00 UTC, 9999-12-31 23:59:59 UTC] mà lịch của nền tảng đổi
# được. 0 và số âm là những thời điểm THẬT (1970-01-01, trước 1970): cột
# `events.ts` và `incidents.first_seen/last_seen` là `REAL NOT NULL`, không có
# giá trị canh nào. Chỉ `ts_ingested` có quy ước "0 = không ghi lại" (cột
# `DEFAULT 0` của hàng cũ; `Event` tự điền khi bằng 0) — xem `time_state`.
# NaN, vô cực, số ngoài khoảng, sai kiểu là KHÔNG HỢP LỆ: không hiện giờ nào
# cho chúng, không đoán giờ thay thế (OverflowError / OSError được chặn).
MIN_TS = -62135596800
MAX_TS = 253402300799

TIME_OK = "ok"
TIME_MISSING = "missing"
TIME_INVALID = "invalid"


def _finite(value) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):     # 10**400 → OverflowError
        return None
    return number if math.isfinite(number) else None


def usable_ts(value) -> float | None:
    """Giây POSIX đổi được sang lịch, hoặc None. Không bao giờ ném lỗi."""
    number = _finite(value)
    if number is None or not MIN_TS <= number <= MAX_TS:
        return None
    return number


def time_state(value, *, zero_is_missing: bool = False) -> str:
    """`missing`, `ok`, hoặc `invalid` (có giá trị nhưng không dùng được: NaN,
    vô cực, ngoài khoảng, sai kiểu). Dữ liệu gốc không bị sửa.

    Thiếu là None hoặc rỗng. Số 0 CHỈ là "thiếu" khi trường có quy ước đó
    (`zero_is_missing=True`, tức `ts_ingested`); với thời điểm xảy ra và mốc
    của incident, 0 là 1970-01-01 00:00:00 UTC thật.
    """
    if value is None or value == "":
        return TIME_MISSING
    if (zero_is_missing and not isinstance(value, bool)
            and isinstance(value, (int, float)) and value == 0):
        return TIME_MISSING
    if format_time(value) is not None:
        return TIME_OK
    return TIME_INVALID


def incident_window(first_seen, last_seen, *, pad: float = INCIDENT_PAD_S,
                    max_window: float = MAX_WINDOW_S) -> tuple[float, float, bool]:
    """(bắt đầu, kết thúc, bị_cắt) của cửa sổ tìm event liên kết.

    Quá 7 ngày thì giữ 7 ngày TẬN CÙNG (gần last_seen nhất) và báo `bị_cắt`:
    event liên kết cũ hơn có thể tồn tại mà không hiện.
    """
    first, last = usable_ts(first_seen), usable_ts(last_seen)
    if first is None or last is None:
        raise ValueError("incident không có mốc thời gian hợp lệ")
    if last < first:
        first, last = last, first
    start, end = first - pad, last + pad
    if end - start > max_window:
        start = end - max_window
        capped = True
    else:
        capped = False
    if format_time(start) is None or format_time(end) is None:
        raise ValueError("cửa sổ incident vượt khỏi lịch")
    return start, end, capped


def nearby_window(anchor_ts, half_width: float) -> tuple[float, float]:
    ts = usable_ts(anchor_ts)
    if ts is None:
        raise ValueError("event không có thời điểm hợp lệ")
    half = max(1.0, min(float(half_width), MAX_WINDOW_S / 2))
    if format_time(ts - half) is None or format_time(ts + half) is None:
        raise ValueError("cửa sổ vượt khỏi lịch")
    return ts - half, ts + half


def order_key(event: dict) -> tuple:
    """Thứ tự tất định: thời điểm SỰ KIỆN, rồi thứ tự lưu (`row_id`), rồi `event_id`.

    Hai event cùng `ts` được xếp theo thứ tự Shield đã LƯU chúng — điều đó
    KHÔNG chứng minh cái nào xảy ra trước. Giao diện đánh dấu các dòng trùng giờ.
    """
    ts = usable_ts(event.get("ts"))
    row_id = event.get("row_id")
    try:
        row = int(row_id) if row_id is not None else 2 ** 63
    except (TypeError, ValueError):
        row = 2 ** 63
    return (math.inf if ts is None else ts, row, str(event.get("event_id") or ""))


def format_time(ts) -> str | None:
    """Giờ ĐỊA PHƯƠNG của máy đang xem, có mili-giây và độ lệch UTC của chính
    thời điểm HIỂN THỊ (đúng cả khi qua giờ mùa hè). None nếu không có mốc
    dùng được (xem `usable_ts`) — không bao giờ ném lỗi vì dữ liệu.

    `ts` là giây POSIX (UTC). Shield không đổi múi giờ hay sửa đồng hồ lệch:
    một event từ probe mang đồng hồ của probe.

    Làm tròn: CẢ mốc thời gian được làm tròn tới mili-giây gần nhất (nửa thì
    lên) TRƯỚC khi đổi sang lịch, nên .9996 sang hẳn giây sau (S3-R4) và giây,
    mili-giây, độ lệch UTC luôn nói về cùng một thời điểm. Hiển thị sai lệch
    tối đa 0,5 ms so với giá trị lưu; không có độ chính xác nào dưới mili-giây.
    Số âm theo đúng quy tắc đó (nửa thì lên, tức về phía +∞): -0.25 là
    1969-12-31 23:59:59.750 UTC, -0.0005 thành 1970-01-01 00:00:00.000.
    """
    value = usable_ts(ts)
    if value is None:
        return None
    try:
        whole, millis = divmod(math.floor(value * 1000 + 0.5), 1000)
        local = time.localtime(whole)
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", local)
    except (OverflowError, OSError, ValueError):    # giới hạn lịch của nền tảng
        return None
    offset = local.tm_gmtoff or 0
    sign = "+" if offset >= 0 else "-"
    hours, minutes = divmod(abs(int(offset)) // 60, 60)
    return f"{stamp}.{millis:03d} {sign}{hours:02d}:{minutes:02d}"


def _key(event: dict) -> str:
    event_id = str(event.get("event_id") or "")
    return f"id:{event_id}" if event_id else f"row:{event.get('row_id')}"


class TimelineModel:
    """Một dòng thời gian: mục tiêu, hai phiên tìm kiếm đã có, các dòng đã nhận.

    - `linked`: các event incident tham chiếu, trong cửa sổ của incident. MỘT
      trang tối đa 500 dòng.
    - `nearby`: event quanh một dòng đã chọn, do người dùng yêu cầu. Ngân sách
      là phần CÒN LẠI của 500 dòng — tổng không bao giờ vượt ngân sách hiển thị.

    Cả hai dùng `EvidenceSearchSession`: phạm vi đóng băng, `request_id` riêng,
    phản hồi cũ bị bỏ. Không có đường truy vấn thứ hai.
    """

    def __init__(self, *, id_factory=None) -> None:
        self._id_factory = id_factory
        self.linked = EvidenceSearchSession(budget=TIMELINE_BUDGET, page=LINKED_PAGE,
                                            id_factory=id_factory)
        self.nearby = EvidenceSearchSession(budget=TIMELINE_BUDGET, page=NEARBY_PAGE,
                                            id_factory=id_factory)
        self._reset()

    def _reset(self) -> None:
        self.target = TARGET_NONE
        self.incident_id = ""
        self.window: tuple[float, float] | None = None
        self.window_capped = False
        self.anchor: dict | None = None
        self.nearby_window: tuple[float, float] | None = None
        self._rows: dict[str, tuple[dict, str]] = {}
        self.linked_ids: set[str] = set()
        self.notice = ""        # khoá dịch của một lời từ chối gần nhất

    def clear(self) -> None:
        self.linked.cancel()
        self.nearby.cancel()
        self._reset()

    # --- yêu cầu ---

    def open_incident(self, incident_id: str, start: float, end: float, *,
                      capped: bool = False) -> dict:
        self.clear()
        self.target = TARGET_INCIDENT
        self.incident_id = str(incident_id)
        self.window = (float(start), float(end))
        self.window_capped = bool(capped)
        return self.linked.start(window_s=end - start, now=end, incident_id=self.incident_id)

    def open_event(self, anchor: dict, half_width: float) -> dict:
        """Dòng thời gian quanh MỘT event (không có incident nào được xét)."""
        start, end = nearby_window(anchor.get("ts"), half_width)
        self.clear()
        self.target = TARGET_EVENT
        self.anchor = dict(anchor)
        self._rows[_key(anchor)] = (self.anchor, LINK_ANCHOR)
        return self._start_nearby(start, end)

    def add_nearby(self, anchor: dict, half_width: float) -> dict | None:
        """Thêm event quanh `anchor` vào dòng thời gian HIỆN TẠI. None = từ chối
        (lý do ở `self.notice`)."""
        if self.target == TARGET_NONE:
            self.notice = "timeline.refused.no_target"
            return None
        if self.linked.pending or self.nearby.pending:
            self.notice = "timeline.refused.pending"
            return None
        if TIMELINE_BUDGET - len(self._rows) <= 0:
            self.notice = "timeline.refused.budget"
            return None
        start, end = nearby_window(anchor.get("ts"), half_width)
        self.anchor = dict(anchor)
        return self._start_nearby(start, end)

    def _start_nearby(self, start: float, end: float) -> dict:
        room = max(1, TIMELINE_BUDGET - len(self._rows))
        self.nearby = EvidenceSearchSession(budget=room, page=min(NEARBY_PAGE, room),
                                            id_factory=self._id_factory)
        self.nearby_window = (start, end)
        self.notice = ""
        return self.nearby.start(window_s=end - start, now=end)

    def more_nearby(self) -> dict | None:
        if len(self._rows) >= TIMELINE_BUDGET:
            self.notice = "timeline.refused.budget"
            return None
        return self.nearby.next_page()

    def send_failed(self, request: dict) -> None:
        for session in (self.linked, self.nearby):
            if session.owns(request.get("request_id")):
                session.send_failed()

    # --- phản hồi ---

    def owns(self, request_id) -> bool:
        return self.linked.owns(request_id) or self.nearby.owns(request_id)

    def accept_result(self, payload: dict) -> bool:
        """True nếu phản hồi này thuộc dòng thời gian (dù đã cũ hay chưa)."""
        request_id = (payload or {}).get("request_id") if isinstance(payload, dict) else None
        if self.linked.owns(request_id):
            for event in self.linked.accept_result(payload) or []:
                if len(self._rows) >= TIMELINE_BUDGET:
                    break
                key = _key(event)
                self.linked_ids.add(key)
                self._rows[key] = (event, LINK_INCIDENT)
            # Event đã thêm từ trước nay hoá ra có liên kết: nâng nhãn lên.
            for key in list(self._rows):
                event, link = self._rows[key]
                if key in self.linked_ids and link != LINK_ANCHOR:
                    self._rows[key] = (event, LINK_INCIDENT)
            return True
        if self.nearby.owns(request_id):
            for event in self.nearby.accept_result(payload) or []:
                key = _key(event)
                if key in self._rows:
                    continue            # đã có (liên kết hoặc gốc): giữ nhãn mạnh hơn
                if len(self._rows) >= TIMELINE_BUDGET:
                    break
                self._rows[key] = (event, self._nearby_link(event))
            return True
        return False

    def accept_error(self, payload: dict) -> bool:
        return self.linked.accept_error(payload) or self.nearby.accept_error(payload)

    def _nearby_link(self, event: dict) -> str:
        """Chỉ một quan hệ DƯƠNG đã được truy vấn chứng minh mới được nêu.

        `linked_ids` là các event mà tìm kiếm liên kết TRƯỚC ĐÓ đã trả về —
        không phải tập tham chiếu hiện tại. Một tham chiếu có thể được thêm sau
        truy vấn đó, nên vắng mặt ở đây không bao giờ là bằng chứng "không tham
        chiếu", dù tìm kiếm đã xong và không bị cắt (S3-R1).
        """
        if self.target != TARGET_INCIDENT:
            return LINK_TIME_ONLY
        if _key(event) in self.linked_ids:
            return LINK_INCIDENT
        return LINK_UNKNOWN

    # --- trình bày ---

    def entries(self) -> list[tuple[dict, str, bool]]:
        """(event, quan hệ, trùng_giờ_với_dòng_trên), theo thứ tự thời gian."""
        ordered = sorted(self._rows.values(), key=lambda pair: order_key(pair[0]))
        out: list[tuple[dict, str, bool]] = []
        previous: float | None = None
        for event, link in ordered:
            ts = usable_ts(event.get("ts"))
            out.append((event, link, ts is not None and ts == previous))
            previous = ts
        return out

    def row_count(self) -> int:
        return len(self._rows)

    def status_lines(self) -> list[tuple[str, dict]]:
        """(khoá dịch, tham số) — nói ĐÚNG mức đầy đủ, không hơn."""
        lines: list[tuple[str, dict]] = []
        if self.target == TARGET_NONE:
            lines.append(("timeline.status.idle", {}))
            if self.notice:     # một lời từ chối phải được nói ra, kể cả khi trống
                lines.append((self.notice, {"budget": TIMELINE_BUDGET}))
            return lines
        if self.target == TARGET_INCIDENT:
            assert self.window is not None
            lines.append(("timeline.scope.incident", {
                "incident": self.incident_id, "start": format_time(self.window[0]) or "?",
                "end": format_time(self.window[1]) or "?"}))
            state = self.linked.state
            if state == SEARCH_PENDING:
                lines.append(("timeline.status.loading", {}))
            elif state == SEARCH_ERROR:
                lines.append(("timeline.status.error", {"error": self.linked.error}))
            elif state != SEARCH_IDLE:
                linked = sum(1 for _e, link in self._rows.values() if link == LINK_INCIDENT)
                if not linked:
                    lines.append(("timeline.status.no_linked", {}))
                else:
                    lines.append(("timeline.status.linked", {"count": linked}))
                if self.linked.refs_truncated:
                    lines.append(("timeline.incomplete.refs", {"limit": self.linked.refs_limit}))
                if state != SEARCH_COMPLETE:
                    lines.append(("timeline.incomplete.budget", {"budget": TIMELINE_BUDGET}))
            if self.window_capped:
                lines.append(("timeline.incomplete.window", {}))
            lines.append(("timeline.scope.outside_window", {}))
        else:
            assert self.anchor is not None
            lines.append(("timeline.scope.event", {
                "event": str(self.anchor.get("event_id") or "?")}))
        if self.nearby_window is not None:
            lines.append(("timeline.scope.nearby", {
                "start": format_time(self.nearby_window[0]) or "?",
                "end": format_time(self.nearby_window[1]) or "?"}))
            state = self.nearby.state
            if state == SEARCH_PENDING:
                lines.append(("timeline.status.loading_nearby", {}))
            elif state == SEARCH_ERROR:
                lines.append(("timeline.status.error", {"error": self.nearby.error}))
            elif state != SEARCH_COMPLETE and state != SEARCH_IDLE:
                lines.append(("timeline.incomplete.nearby", {"rows": self.nearby.rows_received}))
        if any(tie for _e, _l, tie in self.entries()):
            lines.append(("timeline.note.ties", {}))
        if self.notice:
            lines.append((self.notice, {"budget": TIMELINE_BUDGET}))
        lines.append(("timeline.note.not_causal", {}))
        return lines
