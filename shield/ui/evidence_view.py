"""Dựng nội dung cho tab Expert Evidence — THUẦN, không chạm Qt.

Cùng lý do như `incident_view.py`: máy CI không import được PySide6, mà những
chỗ dễ sai nhất của một màn hình bằng chứng lại kiểm được hoàn toàn không cần
Qt — thứ tự trường, khoá dịch, và câu trả lời khi dữ liệu KHÔNG tồn tại.

Nguyên tắc của file này:

- Không có trường nào do model sinh ra. Không có trường nào được dịch nếu nó
  là dữ liệu (đường dẫn, IP, hash, ID, tên tiến trình).
- Nếu Shield không giữ payload gốc thì nói thẳng ra. KHÔNG dựng lại một "raw"
  giả từ các trường đã chuẩn hoá — một bản dựng lại trông y hệt bản gốc là
  cách chắc chắn nhất để một suy đoán được đọc như bằng chứng.
"""

from __future__ import annotations

import uuid as _uuid

from shield.ui.event_catalog import category_key, category_of, kind_name_key

# Thứ tự các nhóm trong màn hình chi tiết. Cố định, vì bốn nhóm này có mức
# đáng tin KHÁC HẲN nhau và phải nhìn thấy khác nhau: định danh là sự thật của
# hệ thống lưu trữ, nguồn gốc là thứ quyết định tin được bao nhiêu, dữ liệu đã
# chuẩn hoá là quan sát, còn liên kết là suy ra tất định.
IDENTITY_FIELDS = ("event_id", "ts", "kind")
PROVENANCE_FIELDS = ("source", "origin", "trust", "collector_version",
                     "content_hash", "signature_status", "ts_ingested")


# Mã lỗi ổn định mà agent gửi trong `command_error` cho truy vấn điều tra
# (Sprint 5), cộng mã của chính giao diện khi mất kết nối. Chỉ những mã này
# được dịch; mã khác hiện nguyên văn như trước. Bản dịch luôn giữ lại mã gốc.
ERROR_CONNECTION_LOST = "connection_lost"
TRANSLATED_ERRORS = ("query_timeout", "query_busy", "query_cancelled", ERROR_CONNECTION_LOST)


def error_text(code, translate) -> str:
    """Mô tả dễ đọc của một mã lỗi đã biết; mã lạ giữ nguyên văn."""
    text = str(code or "")
    return translate(f"evidence.error.{text}") if text in TRANSLATED_ERRORS else text


def with_error_text(params: dict, translate) -> dict:
    """Bản sao `params` với `error` đã dịch (nếu có)."""
    if "error" not in params:
        return params
    return {**params, "error": error_text(params["error"], translate)}


def evidence_detail_rows(event: dict | None, translate, format_ts) -> list[tuple[str, str, str]]:
    """(khoá_nhãn, giá_trị, nhóm). Nhóm để giao diện vẽ tiêu đề phân cách."""
    if not event:
        return [("evidence.not_found", "", "identity")]

    rows: list[tuple[str, str, str]] = []
    for field in IDENTITY_FIELDS:
        value = event.get(field, "")
        if field == "ts":
            # Thời điểm xảy ra: 0 và số âm là thời điểm thật (cột REAL NOT
            # NULL, không có giá trị canh). Chỉ None/rỗng mới là thiếu.
            value = format_ts(value) if value is not None and value != "" else ""
        rows.append((f"evidence.field.{field}", str(value or "—"), "identity"))
        if field == "kind":
            # Danh mục (Sprint 2): tên dễ đọc và nhóm — NHÃN TRÌNH BÀY, đi kèm
            # giá trị `kind` gốc ở dòng trên, không thay nó, không đổi trust.
            name_key = kind_name_key(event.get("kind"))
            rows.append(("evidence.field.kind_name",
                         translate(name_key) if name_key else translate("catalog.kind_unnamed"),
                         "identity"))
            rows.append(("evidence.field.category",
                         translate(category_key(category_of(event.get("kind")))), "identity"))

    for field in PROVENANCE_FIELDS:
        value = event.get(field, "")
        if field == "ts_ingested":
            # Quy ước có sẵn: 0 = hàng cũ, không ghi lại thời điểm nhận.
            value = format_ts(value) if value else ""
        rows.append((f"evidence.field.{field}", str(value or "—"), "provenance"))

    # Dữ liệu đã chuẩn hoá: thứ tự khoá CỐ ĐỊNH (đã sắp), để hai lần mở cùng
    # một event cho ra cùng một màn hình.
    for key in sorted(event.get("data") or {}):
        rows.append((key, _flatten(event["data"][key]), "normalized"))

    rows.append(("evidence.alert_ids",
                 ", ".join(str(i) for i in event.get("alert_ids") or ()) or "—", "links"))
    rows.append(("evidence.incident_ids",
                 ", ".join(str(i) for i in event.get("incident_ids") or ()) or "—", "links"))
    graph = event.get("evidence") or {}
    rows.append(("evidence.graph_ref", str(graph.get("evidence_ref") or "—"), "links"))

    # Câu trả lời khi thứ được hỏi KHÔNG tồn tại. Đây là dòng quan trọng nhất
    # của màn hình này.
    if event.get("raw_retained"):
        rows.append(("evidence.raw_available", str(event.get("raw") or ""), "raw"))
    else:
        rows.append(("evidence.raw_not_retained", "", "raw"))
    return rows


def _flatten(value) -> str:
    """Giá trị bất kỳ -> một dòng. KHÔNG cắt bí mật ra: dữ liệu tới đây đã đi
    qua bộ luật che chung ở `EvidenceQueries`."""
    if isinstance(value, (list, tuple)):
        return ", ".join(_flatten(item) for item in value)
    if isinstance(value, dict):
        return "{" + ", ".join(f"{k}={_flatten(v)}" for k, v in sorted(value.items())) + "}"
    return str(value)


def event_summary(event: dict) -> str:
    """Một dòng tóm tắt cho bảng kết quả. Ghép từ DỮ LIỆU, không diễn giải.

    Cố ý không có câu văn nào: một bản tóm tắt do máy viết ra sẽ được đọc như
    một kết luận, và màn hình này tồn tại để người ta KHÔNG phải tin kết luận
    nào cả.
    """
    data = event.get("data") or {}
    parts = []
    for key in ("exe", "path", "comm", "remote_ip", "ip", "mac", "user",
                "src_ip", "dst_port", "port", "unit", "message"):
        value = data.get(key)
        if value not in (None, "", []):
            parts.append(f"{key}={_flatten(value)}")
        if len(parts) >= 3:
            break
    return " · ".join(parts) if parts else "—"


def event_subject(event: dict) -> str:
    """Đối tượng của event — cùng khái niệm `subject` mà alert đang dùng."""
    data = event.get("data") or {}
    for key in ("subject", "ip", "remote_ip", "src_ip", "mac", "host", "exe", "path", "unit"):
        value = data.get(key)
        if value not in (None, "", []):
            return _flatten(value)
    return event.get("origin", "") or "—"


# --- phiên tìm kiếm lịch sử (Sprint 1: Log Explorer reliability) -------------
#
# Bốn lỗi cũ của nút "Tải thêm" nằm ở giao diện, không ở truy vấn:
#
# 1. Mỗi trang tính lại cửa sổ từ `time.time()`, trong khi con trỏ vẫn là của
#    trang trước — cận dưới trượt lên, và các event gần mép cũ âm thầm biến mất
#    khỏi các trang sau.
# 2. Kết quả nào về cũng được nối vào bảng, kể cả kết quả của một tìm kiếm cũ.
# 3. Lịch sử phân trang không có trần dòng (trần 500 chỉ áp cho luồng trực tiếp).
# 4. Bị cắt ở 500 tham chiếu incident mà không ai biết.
#
# Phần dễ sai đó được đặt ở đây, THUẦN, để kiểm được không cần Qt.

SEARCH_PAGE = 100            # dòng mỗi trang xin agent (agent vẫn tự trần ở 500)
# MỘT trần duy nhất cho bảng của tab (và danh sách dict dòng đi kèm), dù bảng
# đang hiện luồng trực tiếp hay kết quả tìm kiếm. Hai chế độ không bao giờ
# trộn vào cùng một bảng — xem MODE_* bên dưới.
DISPLAY_BUDGET = 500
SEARCH_RESULT_BUDGET = DISPLAY_BUDGET  # trần dòng lịch sử cho MỘT tìm kiếm

# Bảng của tab đang hiện gì. Chuyển chế độ là có quy tắc:
# - LIVE -> PAUSED (tắt Trực tiếp): giữ các dòng trực tiếp, bỏ event mới.
# - PAUSED -> LIVE: tiếp tục luồng trực tiếp trên chính các dòng đó.
# - bất kỳ -> HISTORY (bấm Tìm): xoá bảng, bắt đầu tìm kiếm mới.
# - HISTORY -> LIVE (bật Trực tiếp): HUỶ tìm kiếm (kể cả trang đang chờ) và
#   xoá bảng. Phản hồi muộn của tìm kiếm đó không còn chỗ nào để vào.
MODE_LIVE = "live"
MODE_PAUSED = "paused"
MODE_HISTORY = "history"

# Trạng thái của một phiên tìm kiếm.
SEARCH_IDLE = "idle"
SEARCH_PENDING = "pending"
SEARCH_MORE = "more_available"        # còn trang sau, còn ngân sách
SEARCH_COMPLETE = "complete"          # agent báo hết kết quả trong phạm vi
SEARCH_BUDGET = "budget_reached"      # đủ ngân sách giao diện; CÓ THỂ còn nữa
SEARCH_ERROR = "error"

# Miền số nguyên của ô nhập — TRÙNG với miền agent kiểm (`shield.evidence.
# queries`: INTEGER_FILTER_MAX, SQLITE_INT_MAX, MAX_DECIMAL_DIGITS; một test
# giữ hai bên khớp nhau). Kiểm ở giao diện TRƯỚC `int()`: int() của một chuỗi
# 5000 chữ số ném ValueError (giới hạn 4300 chữ số của Python) ngay trong tay
# giao diện, trước khi yêu cầu kịp tới bộ kiểm có giới hạn của agent.
INPUT_INT_MAX = {"pid": 2**31 - 1, "port": 65535, "uid": 2**32 - 1, "alert_id": 2**63 - 1}
INPUT_MAX_DIGITS = 20


def parse_bounded_int(text: str, name: str) -> int | None:
    """Chuỗi trong ô nhập -> số nguyên trong miền của `name`.

    Rỗng -> None (trường đó không lọc). Còn lại phải là chữ số ASCII, tối đa
    INPUT_MAX_DIGITS ký tự, trong [0, INPUT_INT_MAX[name]]; không thì
    ValueError. Độ dài được kiểm TRƯỚC khi gọi `int()`.
    """
    value = str(text).strip()
    if not value:
        return None
    if len(value) > INPUT_MAX_DIGITS or not (value.isascii() and value.isdigit()):
        raise ValueError(name)
    number = int(value)
    if number > INPUT_INT_MAX[name]:
        raise ValueError(name)
    return number


SEARCH_COMMAND = "expert_search_events"
DETAIL_COMMAND = "expert_get_event"

# Trạng thái của ô chi tiết.
DETAIL_IDLE = "idle"              # chưa chọn gì, hoặc lựa chọn đã bị bỏ
DETAIL_PENDING = "pending"        # đã gửi, đang chờ đúng phản hồi này
DETAIL_SHOWN = "shown"
DETAIL_NOT_FOUND = "not_found"    # agent trả lời: không có event này
DETAIL_FAILED = "failed"          # agent trả lời bằng LỖI — không phải "không có"
DETAIL_NOT_SENT = "not_sent"      # không gửi được yêu cầu


def is_uncorrelated_error(payload) -> bool:
    """`command_error` không mang `request_id` (agent cũ).

    Không quy được về yêu cầu nào: một yêu cầu đã bị thay thế vẫn có thể trả
    lỗi muộn, nên "đang có đúng một yêu cầu chờ" KHÔNG chứng minh lỗi thuộc
    về nó. Lỗi như vậy chỉ được báo là cảnh báo tương thích.
    """
    return isinstance(payload, dict) and not payload.get("request_id")


class EvidenceSearchSession:
    """Một tìm kiếm lịch sử, từ lúc bấm "Tìm" tới khi xong hoặc bị thay.

    - Phạm vi (cửa sổ thời gian + bộ lọc) bị ĐÓNG BĂNG lúc bắt đầu. Trang sau
      dùng đúng phạm vi đó cộng con trỏ `(ts, id)` — đồng hồ chạy tiếp hay ô
      lọc bị sửa giữa chừng đều không đổi được phạm vi đang phân trang.
    - Mỗi yêu cầu mang một `request_id` riêng. Chỉ phản hồi của yêu cầu ĐANG
      CHỜ mới được nhận; phản hồi của tìm kiếm cũ (hoặc trang cũ) bị bỏ.
    - Ngân sách dòng có trần. Chạm trần mà agent vẫn đưa con trỏ thì trạng
      thái là BUDGET — "có thể còn nữa", không phải "đã hết". Không đếm tổng.
    """

    def __init__(self, *, budget: int = SEARCH_RESULT_BUDGET, page: int = SEARCH_PAGE,
                 id_factory=None) -> None:
        self.budget = max(1, int(budget))
        self.page = max(1, int(page))
        self._new_id = id_factory or (lambda: _uuid.uuid4().hex)
        self.generation = 0
        self.scope: dict | None = None
        self.cursor = ""
        self.active_request_id = ""
        self.pending = False
        self.state = SEARCH_IDLE
        self.rows_received = 0
        self.refs_truncated = False
        self.refs_limit = 0
        self.error = ""

    # --- yêu cầu ---

    def start(self, *, window_s: float, now: float, kind: str = "", source: str = "",
              origin: str = "", event_id: str = "", incident_id: str = "",
              alert_id=None, filters: dict | None = None) -> dict:
        """Bắt đầu tìm kiếm MỚI: đóng băng phạm vi và trả về yêu cầu trang đầu.

        Yêu cầu nào đang chờ của tìm kiếm trước đều trở thành cũ từ đây.
        """
        self.generation += 1
        end = float(now)
        self.scope = {
            "start_time": end - float(window_s), "end_time": end,
            "kind": kind, "source": source, "origin": origin,
            "event_id": event_id, "incident_id": incident_id,
            "alert_id": alert_id, "filters": dict(filters or {}),
        }
        self.cursor = ""
        self.rows_received = 0
        self.refs_truncated = False
        self.refs_limit = 0
        self.error = ""
        return self._request()

    def can_load_more(self) -> bool:
        return (not self.pending and self.state == SEARCH_MORE
                and bool(self.cursor) and self.rows_received < self.budget)

    def next_page(self) -> dict | None:
        """Yêu cầu trang kế, cùng phạm vi đã đóng băng. None nếu không được tải thêm."""
        if not self.can_load_more():
            return None
        return self._request()

    def _request(self) -> dict:
        assert self.scope is not None
        request_id = f"evsearch-{self.generation}-{self._new_id()}"
        self.active_request_id = request_id
        self.pending = True
        self.state = SEARCH_PENDING
        limit = max(1, min(self.page, self.budget - self.rows_received))
        return {"cmd": SEARCH_COMMAND, **self.scope, "filters": dict(self.scope["filters"]),
                "limit": limit, "cursor": self.cursor, "request_id": request_id}

    def cancel(self) -> None:
        """Bỏ tìm kiếm hiện tại (rời chế độ lịch sử). Mọi phản hồi của nó, kể
        cả trang đang chờ, từ giờ là cũ."""
        self.generation += 1
        self.scope = None
        self.cursor = ""
        self.active_request_id = ""
        self.pending = False
        self.state = SEARCH_IDLE
        self.rows_received = 0
        self.refs_truncated = False
        self.refs_limit = 0
        self.error = ""

    def send_failed(self) -> None:
        """Gửi không được (mất kết nối): đừng treo ở PENDING mãi."""
        self.pending = False
        self.active_request_id = ""
        self.state = SEARCH_ERROR
        self.error = "not_connected"

    def connection_lost(self) -> bool:
        """Mất kết nối khi một trang ĐÃ GỬI còn chờ (Sprint 5): kết thúc bằng
        lỗi, không treo "Đang tìm…". Phản hồi đến muộn (nếu có) bị bỏ theo
        `request_id`. True nếu có thứ gì đổi."""
        if not self.pending:
            return False
        self.pending = False
        self.active_request_id = ""
        self.state = SEARCH_ERROR
        self.error = ERROR_CONNECTION_LOST
        return True

    # --- phản hồi ---

    def owns(self, request_id) -> bool:
        return bool(self.pending and request_id and request_id == self.active_request_id)

    def accept_result(self, payload: dict) -> list[dict] | None:
        """Các event được nhận vào bảng, hoặc None nếu phản hồi đã cũ."""
        if not isinstance(payload, dict) or not self.owns(payload.get("request_id")):
            return None
        events = [e for e in (payload.get("events") or []) if isinstance(e, dict)]
        room = max(0, self.budget - self.rows_received)
        accepted = events[:room]
        self.rows_received += len(accepted)
        self.cursor = str(payload.get("next_cursor") or "")
        self.refs_truncated = self.refs_truncated or bool(payload.get("refs_truncated"))
        if payload.get("refs_limit"):
            self.refs_limit = int(payload.get("refs_limit") or 0)
        self.pending = False
        self.active_request_id = ""
        more_exists = bool(self.cursor) or len(events) > room
        if self.rows_received >= self.budget and more_exists:
            self.state = SEARCH_BUDGET
        elif more_exists:
            self.state = SEARCH_MORE
        else:
            self.state = SEARCH_COMPLETE
        return accepted

    def accept_error(self, payload: dict) -> bool:
        """True nếu lỗi này thuộc ĐÚNG yêu cầu đang chờ (và đã được ghi nhận).

        Bắt buộc có `request_id` khớp. Lỗi không mang `request_id` không bao
        giờ được gán cho yêu cầu đang chờ — xem `is_uncorrelated_error`.
        """
        if not isinstance(payload, dict) or not self.owns(payload.get("request_id")):
            return False
        self.pending = False
        self.active_request_id = ""
        self.state = SEARCH_ERROR
        self.error = str(payload.get("error") or "error")
        return True

    # --- trình bày ---

    def status(self) -> tuple[str, dict]:
        """(khoá dịch, tham số) mô tả ĐÚNG trạng thái kết quả — không giả vờ đủ."""
        params = {"rows": self.rows_received, "budget": self.budget,
                  "refs_limit": self.refs_limit, "error": self.error}
        key = {
            SEARCH_IDLE: "evidence.search.idle",
            SEARCH_PENDING: "evidence.search.pending",
            SEARCH_MORE: "evidence.search.more",
            SEARCH_COMPLETE: "evidence.search.complete",
            SEARCH_BUDGET: "evidence.search.budget",
            SEARCH_ERROR: "evidence.search.error",
        }[self.state]
        if self.state == SEARCH_COMPLETE and self.refs_truncated:
            # Hết kết quả TRONG số tham chiếu đã xét — không phải "đã đủ hết".
            key = "evidence.search.complete_refs_limited"
        return key, params


class EvidenceDetailRequest:
    """Chi tiết chỉ của lựa chọn HIỆN TẠI.

    Bấm dòng A rồi dòng B: phản hồi chậm của A không được vẽ đè lên B. Tìm
    kiếm mới, bỏ chọn, hay chọn một dòng không có event_id đều `invalidate()`
    yêu cầu đang chờ — phản hồi của nó đến sau cũng bị bỏ.
    """

    def __init__(self, *, id_factory=None) -> None:
        self._new_id = id_factory or (lambda: _uuid.uuid4().hex)
        self.active_request_id = ""
        self.event_id = ""
        self.state = DETAIL_IDLE
        self.error = ""

    def request(self, event_id: str) -> dict:
        self.active_request_id = f"evdetail-{self._new_id()}"
        self.event_id = str(event_id)
        self.state = DETAIL_PENDING
        self.error = ""
        return {"cmd": DETAIL_COMMAND, "event_id": self.event_id,
                "request_id": self.active_request_id}

    def invalidate(self) -> None:
        """Lựa chọn đã đổi hoặc bị bỏ: yêu cầu đang chờ (nếu có) là cũ."""
        self.active_request_id = ""
        self.event_id = ""
        self.state = DETAIL_IDLE
        self.error = ""

    def send_failed(self) -> None:
        self.active_request_id = ""
        self.state = DETAIL_NOT_SENT
        self.error = "not_connected"

    def connection_lost(self) -> bool:
        """Mất kết nối khi chi tiết còn chờ: thất bại có tên (Sprint 5)."""
        if self.state != DETAIL_PENDING or not self.active_request_id:
            return False
        self.active_request_id = ""
        self.state = DETAIL_FAILED
        self.error = ERROR_CONNECTION_LOST
        return True

    def accept(self, payload: dict) -> bool:
        """True nếu đây là kết quả của yêu cầu hiện tại. `event` rỗng nghĩa là
        agent đã tra và KHÔNG có event đó — trạng thái NOT_FOUND."""
        if not isinstance(payload, dict) or not self.owns(payload.get("request_id")):
            return False
        self.active_request_id = ""
        self.state = DETAIL_SHOWN if payload.get("event") else DETAIL_NOT_FOUND
        return True

    def accept_error(self, payload: dict) -> bool:
        """True nếu lỗi này thuộc yêu cầu hiện tại (khớp `request_id`)."""
        if not isinstance(payload, dict) or not self.owns(payload.get("request_id")):
            return False
        self.active_request_id = ""
        self.state = DETAIL_FAILED
        self.error = str(payload.get("error") or "error")
        return True

    def owns(self, request_id) -> bool:
        return bool(request_id) and request_id == self.active_request_id
