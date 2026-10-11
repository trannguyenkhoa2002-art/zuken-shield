"""Dynamic Event Catalog — THUẦN, không chạm Qt (xem docs/LOG_ARCHITECTURE_V2.md §9).

Danh mục loại event cho Evidence Explorer: nhóm các `kind` vào những mục dễ
đọc (Xác thực, Mạng, Thiết bị/USB...) để người dùng chọn một loại rồi xem các
event của đúng loại đó qua đường tìm kiếm ĐÃ CÓ (`expert_search_events`, lọc
chính xác `kind` và — khi cần — `source`).

Nguyên tắc:

- Nhóm là NHÃN TRÌNH BÀY. Không phải quyết định của detector, không mang mức
  rủi ro, không đổi `trust`. Không có trường điểm số nào ở đây.
- `source`, `kind`, `event_id` gốc giữ nguyên. Nhãn dễ đọc đi KÈM giá trị kỹ
  thuật, không thay nó; tìm kiếm luôn dùng giá trị gốc.
- `kind` lạ vẫn hiện (nhóm "Khác / chưa phân loại"), không bị bỏ, không bị
  coi là đáng ngờ.
- "Động" nghĩa là: danh sách biết trước + các cặp (source, kind) mà CỬA SỔ
  NÀY đã thấy (luồng trực tiếp và kết quả đã tải). Đây KHÔNG phải kiểm kê toàn
  bộ lịch sử đã lưu — không có truy vấn DISTINCT/COUNT nào trên kho event.
"""

from __future__ import annotations

from dataclasses import dataclass

CAT_AUTH = "authentication"
CAT_NETWORK = "network"
CAT_DEVICES = "devices"
CAT_PROCESSES = "processes"
CAT_SYSTEM = "system"
CAT_FILES = "files"
CAT_SHIELD = "shield"
CAT_OTHER = "other"

# Thứ tự hiển thị cố định.
CATEGORIES = (CAT_AUTH, CAT_NETWORK, CAT_DEVICES, CAT_PROCESSES, CAT_SYSTEM,
              CAT_FILES, CAT_SHIELD, CAT_OTHER)

# `kind` đã biết -> nhóm. Lấy từ các collector thật trong mã nguồn (journal,
# auditd, kernel/eBPF, endpoint, FIM, packet helper, conn_watch, discovery,
# dns_monitor, syslog, probe log_ingest, response). Ánh xạ theo `kind`, không
# theo `source`: cùng một `process_exec` từ auditd hay kernel vẫn là "Tiến
# trình" — còn source thì vẫn được giữ và hiện riêng (xem `EventCatalog`).
KIND_CATEGORY: dict[str, str] = {
    # Xác thực
    "ssh_login": CAT_AUTH,
    "ssh_failed_password": CAT_AUTH,
    "ssh_auth_success": CAT_AUTH,
    "ssh_auth_failure": CAT_AUTH,
    "sudo_failed": CAT_AUTH,
    "sudo_failure": CAT_AUTH,
    # Mạng
    "tcp_syn": CAT_NETWORK,
    "tcp_ack": CAT_NETWORK,
    "tcp_ack_seen": CAT_NETWORK,
    "tcp_ack_window": CAT_NETWORK,
    "arp_reply": CAT_NETWORK,
    "arp_request": CAT_NETWORK,
    "ndp_advertisement": CAT_NETWORK,
    "icmp_redirect": CAT_NETWORK,
    "dhcp_offer": CAT_NETWORK,
    "dns_query_out": CAT_NETWORK,
    "dns_resolvers": CAT_NETWORK,
    "host_seen": CAT_NETWORK,
    "socket_connect": CAT_NETWORK,
    "listener_opened": CAT_NETWORK,
    "listener_closed": CAT_NETWORK,
    "listener_observed": CAT_NETWORK,
    "promisc_mode": CAT_NETWORK,
    # Thiết bị và USB
    "usb_added": CAT_DEVICES,
    "usb_removed": CAT_DEVICES,
    "usb_new": CAT_DEVICES,
    "usb_device_added": CAT_DEVICES,
    # Tiến trình
    "process_exec": CAT_PROCESSES,
    "process_exit": CAT_PROCESSES,
    "process_started": CAT_PROCESSES,
    "process_exited": CAT_PROCESSES,
    # Hệ thống và dịch vụ
    "service_changed": CAT_SYSTEM,
    "syslog_message": CAT_SYSTEM,
    "log_line": CAT_SYSTEM,
    # Tệp và toàn vẹn
    "file_created": CAT_FILES,
    "file_deleted": CAT_FILES,
    "file_modified": CAT_FILES,
    "file_open": CAT_FILES,
    "file_write": CAT_FILES,
    "security_file_changed": CAT_FILES,
    # Nội bộ Shield
    "response_verification_failed": CAT_SHIELD,
    "probe_spool_overflow": CAT_SHIELD,
}

# Trần bộ nhớ của phần "đã thấy". Vượt trần thì cặp mới KHÔNG được liệt kê,
# và số LẦN QUAN SÁT bị bỏ được đếm và nói ra — không âm thầm mất. Đếm lần
# quan sát chứ không đếm cặp khác nhau: đếm cặp khác nhau sẽ phải nhớ mọi cặp
# bị bỏ, tức một tập không có trần.
MAX_OBSERVED = 512
# Giá trị dài hơn thế không phải `kind`/`source` thật của Shield; không liệt
# kê (cắt ngắn rồi tìm theo giá trị đã cắt sẽ là tìm SAI thứ).
MAX_VALUE_CHARS = 128
# Độ dài tối đa khi HIỂN THỊ trong ô chọn.
MAX_DISPLAY_CHARS = 64


def category_of(kind) -> str:
    """Nhóm trình bày của một `kind`. Lạ -> "other". Không bao giờ ném lỗi."""
    return KIND_CATEGORY.get(kind, CAT_OTHER) if isinstance(kind, str) else CAT_OTHER


def kind_name_key(kind) -> str | None:
    """Khoá dịch tên dễ đọc của `kind` đã biết; None nếu `kind` lạ."""
    return f"catalog.kind.{kind}" if isinstance(kind, str) and kind in KIND_CATEGORY else None


def category_key(category: str) -> str:
    return f"catalog.cat.{category if category in CATEGORIES else CAT_OTHER}"


def display_value(value) -> str:
    """Giá trị kỹ thuật -> một dòng an toàn để HIỂN THỊ (không dùng để tìm).

    Ký tự điều khiển (xuống dòng, tab, NUL...) thành "?" và quá dài thì cắt
    với "…". Có khoảng trắng ở đầu/cuối (hoặc chỉ toàn khoảng trắng) thì đặt
    trong ngoặc kép, để `" a "` không trông giống `a` và `"   "` không trông
    giống "mọi nguồn". Giá trị gốc vẫn được giữ nguyên trong dữ liệu của mục
    chọn, và tìm kiếm dùng đúng giá trị gốc đó.
    """
    text = "".join(ch if ch.isprintable() else "?" for ch in str(value))
    if text != text.strip():
        text = f'"{text}"'
    if len(text) > MAX_DISPLAY_CHARS:
        text = text[:MAX_DISPLAY_CHARS - 1] + "…"
    return text


# Độ dài tối đa của dạng thoát khi HIỂN THỊ trong dòng giải thích.
MAX_ESCAPED_CHARS = 160


def escape_identifier(value) -> str:
    """Giá trị kỹ thuật -> dạng thoát, một dòng, nhìn thấy được hết (chỉ để HIỂN THỊ).

    Ký tự không in được (BOM `\\ufeff`, khoảng trắng không ngắt, ký tự điều
    khiển...) thành `\\uXXXX` / `\\UXXXXXXXX`; dấu `\\` thành `\\\\` để
    `\\ufeff` gõ thật và BOM thật không trùng nhau. Có khoảng trắng đầu/cuối
    (hoặc chỉ toàn khoảng trắng, hoặc rỗng) thì đặt trong ngoặc kép. Quá dài
    thì cắt với "…". Giá trị gốc không bao giờ bị đổi; tìm kiếm dùng giá trị gốc.
    """
    parts = []
    for ch in str(value):
        if ch == "\\":
            parts.append("\\\\")
        elif ch == " " or ch.isprintable():
            parts.append(ch)
        elif ord(ch) <= 0xFFFF:
            parts.append(f"\\u{ord(ch):04x}")
        else:
            parts.append(f"\\U{ord(ch):08x}")
    text = "".join(parts)
    if not text or text != text.strip():
        text = f'"{text}"'
    if len(text) > MAX_ESCAPED_CHARS:
        text = text[:MAX_ESCAPED_CHARS - 1] + "…"
    return text


def needs_escaped_display(value, shown: str) -> bool:
    """True khi ô nhập KHÔNG cho người dùng thấy đúng giá trị: Qt đã đổi chữ
    (ví dụ bỏ BOM đầu), có ký tự vô hình, hoặc khoảng trắng đầu/cuối."""
    if value == shown == "":
        return False            # "mọi nguồn": rỗng thật, không có gì bị ẩn
    return value != shown or escape_identifier(value) != value


def _usable(value) -> bool:
    return isinstance(value, str) and 0 < len(value) <= MAX_VALUE_CHARS


@dataclass(frozen=True)
class CatalogEntry:
    """Một mục chọn được: `kind` chính xác, và `source` chính xác hoặc ""
    (= mọi nguồn). Đây đúng là hai bộ lọc mà tìm kiếm đã có."""

    kind: str
    source: str = ""

    def request_filters(self) -> dict:
        return {"kind": self.kind, "source": self.source}


class EventCatalog:
    """Danh mục động: loại đã biết + cặp (source, kind) đã thấy, có trần."""

    def __init__(self, *, max_observed: int = MAX_OBSERVED) -> None:
        self.max_observed = max(0, int(max_observed))
        # dict giữ thứ tự chèn; giá trị không dùng — đây là một tập có thứ tự.
        self._observed: dict[tuple[str, str], None] = {}
        # Số LẦN quan sát một cặp chưa liệt kê bị bỏ vì vượt trần. Cùng một
        # cặp bị bỏ hai lần thì đếm hai — đây không phải số cặp khác nhau.
        self.omitted = 0
        self.unusable = 0      # event có kind/source không dùng được để tìm

    def observe(self, event) -> bool:
        """Ghi nhận một event đã thấy. True nếu nó thêm một cặp MỚI vào danh mục.

        False cũng có thể đi kèm `omitted` tăng (danh mục đầy) — bên gọi cần so
        `omitted` trước/sau để cập nhật cảnh báo. Chỉ đọc `source` và `kind`;
        không đổi gì trong event, và không bao giờ cắt/chuẩn hoá chúng.
        """
        if not isinstance(event, dict):
            return False
        kind, source = event.get("kind"), event.get("source")
        if not _usable(kind) or not _usable(source):
            self.unusable += 1
            return False
        pair = (str(source), str(kind))       # đã là str (xem `_usable`)
        if pair in self._observed:
            return False
        if len(self._observed) >= self.max_observed:
            self.omitted += 1
            return False
        self._observed[pair] = None
        return True

    def observed_pairs(self) -> list[tuple[str, str]]:
        return list(self._observed)

    def is_observed(self, kind: str) -> bool:
        return any(k == kind for _s, k in self._observed)

    def kinds(self, category: str) -> list[str]:
        """Các `kind` của một nhóm: đã biết (dù chưa thấy) + đã thấy. Sắp xếp."""
        known = {k for k, c in KIND_CATEGORY.items() if c == category}
        seen = {k for _s, k in self._observed if category_of(k) == category}
        return sorted(known | seen)

    def entries(self, category: str) -> list[CatalogEntry]:
        """Mục chọn của một nhóm. Mỗi `kind` có một mục "mọi nguồn", rồi một mục
        riêng cho TỪNG nguồn đã thấy — để hai nguồn khác nhau không bị gộp khi
        nguồn quan trọng (ví dụ `process_exec` từ auditd và từ kernel)."""
        out: list[CatalogEntry] = []
        for kind in self.kinds(category):
            out.append(CatalogEntry(kind))
            for source in sorted(s for s, k in self._observed if k == kind):
                out.append(CatalogEntry(kind, source))
        return out
