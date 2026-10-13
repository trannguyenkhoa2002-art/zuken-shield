"""Chạy truy vấn điều tra (Expert Evidence) NGOÀI vòng lặp chính của agent
(Sprint 5, docs/LOG_ARCHITECTURE_V2.md §12).

Trước đây `expert_search_events` / `expert_get_event` chạy đồng bộ ngay trên
luồng asyncio của agent, qua connection dùng chung của `Store`. Một câu chạy
lâu — hoặc chỉ đứng CHỜ khoá database tới `busy_timeout` 5 giây — làm đứng
toàn bộ vòng lặp: mọi client IPC, hàng đợi event, mọi bộ hẹn giờ. Ngân sách
thời gian của `EvidenceQueries` chỉ được kiểm GIỮA hai câu lệnh, nên không cắt
được một câu đang chạy.

Ở đây, MỘT dịch vụ sở hữu TRỌN vòng đời của một yêu cầu đã nhận:

    nhận (giữ một chỗ) → SQL trên worker → nhật ký truy vấn bắt buộc → kết quả

- **Một chỗ cho cả vòng đời (S5-R1).** Một yêu cầu được nhận giữ một chỗ từ
  lúc nhận cho tới khi nhật ký bắt buộc của nó đã XONG (ghi được, hoặc thất
  bại rõ ràng) — không nhả khi SQL vừa xong. Tối đa `1 + QUERY_QUEUE_LIMIT`
  yêu cầu cùng lúc, cộng mọi client. Hết chỗ thì từ chối NGAY (`query_busy`):
  không chạy SQL, không xếp nhật ký nào.
- **Luồng SQL: một luồng, một connection chỉ đọc.** Luồng worker TỰ MỞ
  connection của nó (`mode=ro` + `PRAGMA query_only`), dùng nó một mình, và
  tự đóng nó. Không tắt kiểm tra luồng của sqlite3. Mỗi câu SELECT là một
  lần đọc tự-commit; không giữ WAL lâu hơn câu đó.
- **Cắt được câu đang chạy.** `set_progress_handler` trả về khác 0 khi quá
  hạn (tính từ lúc job BẮT ĐẦU chạy) hoặc khi đang dừng; SQLite huỷ câu lệnh.
  Chờ khoá thì progress handler KHÔNG được gọi: `busy_timeout` = TOÀN BỘ
  ngân sách, đặt lại cho từng job (không phải "phần còn lại").
- **Luồng nhật ký: một luồng riêng của dịch vụ (S5-R1, S5-R2).** Nhật ký bắt
  buộc (ghi qua `Store`, connection ghi có khoá của Store — KHÔNG qua
  connection chỉ đọc) chạy trên luồng này, không trên executor dùng chung.
  Nó chạy dù người gọi đã thôi chờ (huỷ handler, client ngắt): bằng chứng đã
  đọc thì nhật ký phải được ghi. Kết quả chỉ được trả SAU khi ghi xong.
- **Vòng lặp không chờ đồng bộ.** `run()` là một awaitable
  (`asyncio.wrap_future`).
- **Chờ khoá Store có hạn (S5-R2, vòng 2).** Nhật ký lấy khoá tiến trình của
  Store qua `Store.add_audit_log_within(hạn, …)`: tối đa `AUDIT_LOCK_TIMEOUT_S`
  (bằng `busy_timeout` 5 giây của chính Store). Không lấy được thì yêu cầu
  thất bại thật (`audit_failed`, không trả dữ liệu) và KHÔNG ghi gì về sau.
  Khi đang dừng, mọi nhật ký còn lại dùng CHUNG một hạn dừng (tính từ lúc bắt
  đầu dừng), nên tổng thời gian chờ khoá khi dừng có trần dù còn mấy nhật ký.
  Một lần ghi ĐÃ lấy được khoá thì chạy tới hết — không bị cắt (xem `ShutdownReport`).
- **Dừng có kiểm soát (S5-R2).** `signal_stop()` không chặn và không đi qua
  executor nào: từ chối việc mới, ngắt câu đang chạy, gửi dấu dừng. Luồng SQL
  huỷ việc đang chờ (`query_cancelled`), đóng connection CỦA NÓ, rồi mới gửi
  dấu dừng cho luồng nhật ký — nên mọi nhật ký đã bắt buộc (của lần đọc đã
  xong) được chạy trước. `aclose()` trả về `ShutdownReport`: `clean` chỉ khi
  CẢ HAI luồng đã kết thúc; nếu không, báo luồng nào còn sống, nhật ký đang ở
  pha nào (chờ khoá / đang ghi) và Store đã an toàn để đóng chưa.
- **Rào chuyển giao SQL → nhật ký (S5-R2-QA2).** Luồng SQL chỉ được xếp một
  nhật ký bắt buộc khi "cửa chuyển giao" còn mở — kiểm VÀ xếp trong cùng một
  lần giữ khoá của dịch vụ. Dừng ĐÓNG cửa này ngay (cũng dưới khoá đó) và gửi
  dấu dừng cho luồng nhật ký trong CÙNG bước: mọi nhật ký đã nợ nằm trước dấu,
  không gì xếp được sau nó. Nên luồng nhật ký dừng được mà KHÔNG phải chờ một
  câu SQL bị kẹt; một lần đọc xong SAU rào thì kết thúc `query_cancelled` —
  không nhật ký, không dữ liệu — và không bao giờ chạm Store.
- **Khởi động an toàn ngoại lệ (S5-R3).** Hai luồng được khởi động dưới khoá
  của dịch vụ. Luồng nào không khởi động được thì luồng kia (nếu đã chạy) được
  dừng ngay bằng dấu dừng riêng, mọi việc đã nhận được kết thúc đúng một lần,
  dịch vụ chuyển sang trạng thái dừng, và lỗi gốc được ném lại cho người gọi.
- Luồng KHÔNG phải daemon, chỉ được tạo ở yêu cầu đầu tiên, và tự dừng khi
  luồng chính đã kết thúc (đường lỗi không gọi `close`).

Bỏ một kết quả cũ ở giao diện (theo `request_id`) KHÔNG phải là huỷ truy vấn.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import logging
import queue
import sqlite3
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shield.evidence.queries import DEFAULT_TIMEOUT_S, EvidenceQueries, QueryTimeout

logger = logging.getLogger("shield.evidence.query_service")

# Số yêu cầu được nhận THÊM, ngoài một câu đang chạy. Trần này tính TRỌN vòng
# đời (chờ SQL, chạy SQL, chờ/ghi nhật ký bắt buộc), cho mọi client cộng lại.
QUERY_QUEUE_LIMIT = 8
# Luồng rảnh tự kiểm định kỳ: luồng chính đã kết thúc (tiến trình đang thoát
# mà `close()` không được gọi — đường lỗi) thì tự dừng, không giữ tiến trình.
IDLE_POLL_S = 0.5
# SQLite gọi progress handler sau chừng này lệnh máy ảo.
PROGRESS_STEPS = 1000
# Hạn CHỜ khoá tiến trình của Store cho một nhật ký bắt buộc (S5-R2). Cùng số
# với `PRAGMA busy_timeout=5000` mà Store tự đặt cho chờ khoá SQLite, và với
# ngân sách SQL của một truy vấn: một nhật ký chờ khoá lâu hơn thời gian mà
# chính Store chấp nhận chờ database là một nhật ký không ghi được lúc này.
AUDIT_LOCK_TIMEOUT_S = 5.0
# Phần dư khi dừng, ngoài ngân sách SQL và hạn chờ khoá: cho việc lên lịch luồng
# và một lần ghi ngắn bình thường (vài mili-giây).
AUDIT_GRACE_S = 1.0

AUDIT_IDLE = "idle"
AUDIT_WAITING_LOCK = "waiting_lock"
AUDIT_WRITING = "writing"

ERROR_TIMEOUT = "query_timeout"
ERROR_BUSY = "query_busy"
ERROR_CANCELLED = "query_cancelled"


class QueryBusy(RuntimeError):
    """Hết chỗ: yêu cầu bị từ chối, KHÔNG chạy SQL, KHÔNG xếp nhật ký."""

    code = ERROR_BUSY


class QueryCancelled(RuntimeError):
    """Truy vấn không chạy (hoặc bị cắt) vì dịch vụ đang dừng."""

    code = ERROR_CANCELLED


class AuditFailed(RuntimeError):
    """Đọc xong nhưng nhật ký bắt buộc không ghi được: KHÔNG trả dữ liệu.
    Lỗi gốc ở `__cause__` (người gọi quyết định lỗi nào là lỗi database)."""


@dataclass
class AuditContext:
    """Truyền cho hàm nhật ký: hạn chờ khoá và cách báo "đã lấy khoá, đang ghi"."""

    deadline: float                         # time.monotonic()
    mark_writing: Callable[[], None]

    def remaining(self) -> float:
        return max(0.0, self.deadline - time.monotonic())


@dataclass(frozen=True)
class ShutdownReport:
    """Kết quả dừng có thể phân biệt (S5-R2). `bool(report)` == `clean`.

    - `clean`: cả hai luồng đã kết thúc — connection đọc đã đóng trên luồng
      của nó, mọi nhật ký đã xong, không gì của dịch vụ còn chạm Store.
    - `store_safe_to_close`: luồng nhật ký đã kết thúc VÀ cửa chuyển giao đã
      đóng (hoặc không còn luồng SQL nào): không nhật ký hiện có hay về sau
      nào còn chạm được Store. Luồng SQL tự nó không bao giờ dùng Store (nó có
      connection riêng); một luồng SQL còn sống chỉ làm `clean` False.
    - `audit_phase`: `idle` / `waiting_lock` / `writing` lúc báo cáo.
    """

    clean: bool
    sql_thread_alive: bool
    audit_thread_alive: bool
    audit_phase: str
    in_flight: int
    startup_error: str = ""
    handoff_closed: bool = False

    @property
    def store_safe_to_close(self) -> bool:
        return not self.audit_thread_alive and (self.handoff_closed or not self.sql_thread_alive)

    def __bool__(self) -> bool:
        return self.clean


def read_only_connector(path: Path) -> Callable[[], sqlite3.Connection]:
    """Hàm mở connection CHỈ ĐỌC tới đúng file database của Store.

    Đường dẫn là BẮT BUỘC và phải tuyệt đối: không có đường mặc định, nên một
    cấu hình thiếu không bao giờ rơi về database thật của máy. Không dùng
    `immutable=1`: database vẫn đang được agent ghi (WAL).
    """
    if path is None:
        raise ValueError("cần đường dẫn database tường minh")
    resolved = Path(path)
    if not resolved.is_absolute():
        raise ValueError(f"đường dẫn database phải tuyệt đối: {resolved}")
    uri = resolved.as_uri() + "?mode=ro"

    def connect() -> sqlite3.Connection:
        # timeout=0: thời gian chờ khoá do worker đặt theo ngân sách từng câu.
        return sqlite3.connect(uri, uri=True, timeout=0, isolation_level=None)

    return connect


@dataclass
class _Job:
    caller: str
    work: Callable[[EvidenceQueries], object]
    audit: Callable[[Any, dict, AuditContext], None] | None
    future: concurrent.futures.Future


class InvestigationQueryService:
    """Xem docstring module."""

    def __init__(self, connect: Callable[[], sqlite3.Connection], *,
                 timeout_s: float = DEFAULT_TIMEOUT_S,
                 queue_limit: int = QUERY_QUEUE_LIMIT,
                 name: str = "shield-investigation-query") -> None:
        self._connect = connect
        self.timeout_s = max(0.01, float(timeout_s))
        self.queue_limit = max(0, int(queue_limit))
        # Trần đầu-cuối: số yêu cầu đã nhận mà chưa xong HẲN (kể cả nhật ký).
        self.capacity = 1 + self.queue_limit
        self._sql_jobs: queue.SimpleQueue[_Job | None] = queue.SimpleQueue()
        self._audit_jobs: queue.SimpleQueue[tuple[_Job, object, dict] | None] = queue.SimpleQueue()
        self._lock = threading.Lock()
        self._in_flight = 0         # nhận rồi, chưa xong hẳn
        self._waiting = 0           # đang chờ trong hàng SQL
        self._running = False
        self._stopping = threading.Event()
        self._drain_deadline: float | None = None   # hạn chờ khoá chung khi dừng
        # Cửa chuyển giao SQL -> nhật ký. CHỈ đổi/đọc dưới `self._lock`; đóng
        # một lần, cùng lúc gửi dấu dừng cho luồng nhật ký (`_close_handoff_locked`).
        self._handoff_open = True
        self._audit_phase = AUDIT_IDLE
        self._startup_error: BaseException | None = None
        self._deadline: float | None = None
        self._interrupt_reason = ""
        self._conn: sqlite3.Connection | None = None      # CHỈ luồng SQL dùng
        self._worker = threading.Thread(target=self._sql_loop, name=name, daemon=False)
        self._auditor = threading.Thread(target=self._audit_loop, name=name + "-audit",
                                         daemon=False)
        self.stats = {"accepted": 0, "rejected": 0, "completed": 0, "timed_out": 0,
                      "cancelled": 0, "failed": 0, "audited": 0, "audit_failed": 0,
                      "audit_lock_timeouts": 0, "fenced_after_read": 0,
                      "connections_opened": 0, "connections_closed": 0}

    def _count(self, key: str) -> None:
        with self._lock:
            self.stats[key] += 1

    # --- vòng đời ---

    def start(self) -> None:
        """Khởi động hai luồng (một lần). An toàn ngoại lệ (S5-R3): nếu một
        luồng không khởi động được, luồng kia (nếu đã chạy) được dừng, mọi việc
        đã nhận được kết thúc, dịch vụ chuyển sang dừng, và lỗi GỐC được ném lại."""
        failure: BaseException | None = None
        with self._lock:
            stopping = self._stopping.is_set()
            if not stopping and self._auditor.ident is None and self._worker.ident is None:
                try:
                    self._auditor.start()
                except BaseException as exc:  # noqa: BLE001 — ném lại bên dưới
                    failure = exc
                else:
                    try:
                        self._worker.start()
                    except BaseException as exc:  # noqa: BLE001 — ném lại bên dưới
                        failure = exc
                if failure is not None:
                    # Luồng SQL sẽ không bao giờ đóng cửa chuyển giao: đóng
                    # thay nó (kèm dấu dừng cho luồng nhật ký, nếu nó đã chạy).
                    # Chưa có lần đọc nào, nên không có nhật ký nào đang nợ.
                    self._close_handoff_locked()
                    self._startup_error = failure
                    self._stopping.set()
                    if self._drain_deadline is None:
                        self._drain_deadline = time.monotonic()
        if failure is not None:
            self._drain_sql(QueryCancelled(ERROR_CANCELLED))
            if self._auditor.ident is not None:
                self._auditor.join(IDLE_POLL_S + 1.0)
            raise failure
        if stopping:
            self._drain_sql(QueryCancelled(ERROR_CANCELLED))

    @property
    def alive(self) -> bool:
        return self._worker.is_alive() or self._auditor.is_alive()

    def report(self) -> ShutdownReport:
        """Trạng thái hiện tại, dạng có thể phân biệt (xem `ShutdownReport`)."""
        sql_alive, audit_alive = self._worker.is_alive(), self._auditor.is_alive()
        return ShutdownReport(
            clean=self._stopping.is_set() and not sql_alive and not audit_alive,
            sql_thread_alive=sql_alive, audit_thread_alive=audit_alive,
            audit_phase=self._audit_phase, in_flight=self.in_flight(),
            startup_error=repr(self._startup_error) if self._startup_error else "",
            handoff_closed=self._handoff_closed())

    def _handoff_closed(self) -> bool:
        with self._lock:
            return not self._handoff_open

    def _close_handoff_locked(self) -> None:
        """Đóng cửa chuyển giao SQL -> nhật ký (một lần) và gửi dấu dừng cho
        luồng nhật ký TRONG CÙNG bước. Phải được gọi khi đang giữ `self._lock`
        — cùng khoá mà luồng SQL giữ khi kiểm-và-xếp một nhật ký, nên không có
        nhật ký nào lọt vào sau dấu dừng."""
        if self._handoff_open:
            self._handoff_open = False
            self._audit_jobs.put(None)

    @property
    def closed(self) -> bool:
        """Đã dừng HẲN: cả hai luồng đã kết thúc (connection đã đóng, mọi
        nhật ký bắt buộc đã xong) — hoặc chưa từng chạy."""
        return self._stopping.is_set() and not self.alive

    def pending(self) -> int:
        """Số việc đang chờ trong hàng SQL (chưa chạy)."""
        with self._lock:
            return self._waiting

    def in_flight(self) -> int:
        """Số yêu cầu đã nhận mà chưa xong hẳn (chờ SQL, chạy SQL, chờ nhật ký)."""
        with self._lock:
            return self._in_flight

    def signal_stop(self) -> None:
        """Bắt đầu dừng. KHÔNG chặn và KHÔNG qua executor: an toàn để gọi
        thẳng trên vòng lặp asyncio dù executor dùng chung đang đầy."""
        with self._lock:
            self._stopping.set()
            if self._drain_deadline is None:
                # MỘT hạn chờ khoá cho mọi nhật ký còn lại (S5-R2).
                self._drain_deadline = time.monotonic() + AUDIT_LOCK_TIMEOUT_S
            # Rào (S5-R2-QA2): từ đây không lần đọc nào xếp thêm nhật ký được;
            # mọi nhật ký đã nợ đứng trước dấu dừng của luồng nhật ký.
            self._close_handoff_locked()
        conn = self._conn
        if conn is not None:
            try:
                conn.interrupt()        # sqlite3_interrupt: được phép từ luồng khác
            except sqlite3.ProgrammingError:
                pass                    # vừa đóng xong
        # Huỷ NGAY việc còn chờ trong hàng SQL, ở đây — không đợi luồng SQL (nó
        # có thể đang kẹt trong một câu lệnh). Mỗi việc chỉ được lấy ra một lần
        # (SimpleQueue), nên không bao giờ bị kết thúc hai lần dù luồng SQL
        # cũng dọn. Dấu dừng gửi SAU khi dọn, để không bị chính lần dọn này nuốt.
        self._drain_sql(QueryCancelled(ERROR_CANCELLED))
        self._sql_jobs.put(None)

    def default_grace_s(self) -> float:
        """Thời gian dừng êm mặc định: ngân sách SQL (chờ khoá SQLite + chạy)
        + hạn chờ khoá Store chung khi dừng + phần dư."""
        return self.timeout_s + AUDIT_LOCK_TIMEOUT_S + AUDIT_GRACE_S

    def close(self, join_timeout_s: float | None = None) -> ShutdownReport:
        """Dừng đồng bộ (kiểm thử, công cụ). Xem `ShutdownReport`."""
        self.signal_stop()
        budget = self.default_grace_s() if join_timeout_s is None else join_timeout_s
        deadline = time.monotonic() + budget
        for thread in (self._worker, self._auditor):
            if thread.is_alive():
                thread.join(max(0.0, deadline - time.monotonic()))
        return self.report()

    async def aclose(self, grace_s: float | None = None) -> ShutdownReport:
        """Dừng không chặn vòng lặp và KHÔNG chờ executor dùng chung.

        Trong thời gian dừng êm: cửa chuyển giao đã đóng, SQL bị cắt, việc chờ
        bị huỷ, mọi nhật ký đã nợ chạy hoặc hết hạn chờ khoá theo hạn dừng
        chung. Kết quả có thể:
        - `clean`: cả hai luồng đã dừng.
        - một câu SQL còn kẹt: `sql_thread_alive`, KHÔNG `clean`, nhưng
          `store_safe_to_close` (luồng nhật ký đã dừng, cửa đã đóng).
        - một nhật ký ĐANG GHI dưới khoá Store: `audit_phase == "writing"`,
          `store_safe_to_close` False — ngoại lệ chờ không giới hạn đã được duyệt.
        `store_safe_to_close` False = KHÔNG được đóng Store."""
        self.signal_stop()
        budget = self.default_grace_s() if grace_s is None else grace_s
        deadline = time.monotonic() + budget
        while self.alive and time.monotonic() < deadline:
            await asyncio.sleep(0.01)
        return self.report()

    async def wait_until_store_safe(self, warn_every_s: float = 10.0,
                                    idle_limit_s: float | None = None) -> ShutdownReport:
        """Chờ luồng nhật ký kết thúc.

        KHÔNG giới hạn CHỈ trong lúc một nhật ký ĐANG GHI dưới khoá Store
        (`audit_phase == "writing"`: ngoại lệ đã được duyệt — lần ghi đó bị
        chặn bởi `busy_timeout` 5 giây của SQLite cho mỗi câu lệnh, nhưng không
        gì với fsync của nhân hệ điều hành; docs §12.6). Mọi pha khác (rảnh,
        chờ khoá có hạn) có trần `idle_limit_s` (mặc định: hạn chờ khoá + phần
        dư), tính từ lần cuối thấy nó không ghi. Hết trần thì trả báo cáo như
        nó là — không bao giờ gọi một luồng rảnh là "đang ghi"."""
        self.signal_stop()
        limit = (AUDIT_LOCK_TIMEOUT_S + AUDIT_GRACE_S) if idle_limit_s is None else idle_limit_s
        last_warn = time.monotonic()
        not_writing_since: float | None = None
        while self._auditor.is_alive():
            now = time.monotonic()
            if self._audit_phase == AUDIT_WRITING:
                not_writing_since = None
            elif not_writing_since is None:
                not_writing_since = now
            elif now - not_writing_since > limit:
                break
            await asyncio.sleep(0.02)
            if now - last_warn >= warn_every_s:
                last_warn = now
                if self._audit_phase == AUDIT_WRITING:
                    logger.warning("investigation audit still writing under the Store lock "
                                   "(%d in flight)", self.in_flight())
        return self.report()

    async def wait_closed(self, warn_every_s: float = 10.0) -> ShutdownReport:
        """Chờ tới khi dừng HẲN (cả hai luồng), không giới hạn (kiểm thử, công cụ)."""
        self.signal_stop()
        last = time.monotonic()
        while self.alive:
            await asyncio.sleep(0.05)
            if time.monotonic() - last >= warn_every_s:
                last = time.monotonic()
                logger.warning("investigation query service still settling: %d in flight",
                               self.in_flight())
        return self.report()

    # --- gửi việc ---

    def submit(self, caller: str, work: Callable[[EvidenceQueries], object],
               audit: Callable[[Any, dict, AuditContext], None] | None = None
               ) -> concurrent.futures.Future:
        """Nhận việc (giữ một chỗ tới khi xong hẳn) hoặc từ chối NGAY.

        Kết quả của future: `(giá_trị, mục_nhật_ký_cuối)`, chỉ sau khi `audit`
        (nếu có) đã ghi xong. `audit` lỗi -> `AuditFailed` (lỗi gốc ở `__cause__`).
        """
        future: concurrent.futures.Future = concurrent.futures.Future()
        with self._lock:
            if self._stopping.is_set():
                self.stats["cancelled"] += 1
                raise QueryCancelled(ERROR_CANCELLED)
            if self._in_flight >= self.capacity:
                self.stats["rejected"] += 1
                raise QueryBusy(ERROR_BUSY)
            self._in_flight += 1
            self._waiting += 1
            self.stats["accepted"] += 1
            self._sql_jobs.put(_Job(str(caller), work, audit, future))
        self.start()
        return future

    async def run(self, caller: str, work: Callable[[EvidenceQueries], object],
                  audit: Callable[[Any, dict, AuditContext], None] | None = None):
        """Chạy trọn vòng đời; vòng lặp không bị chặn.

        Huỷ coroutine gọi khi việc còn CHỜ SQL: việc đó không chạy. Khi SQL đã
        chạy: SQL chạy tới khi xong hoặc tới ngân sách, và NHẬT KÝ BẮT BUỘC vẫn
        được ghi — huỷ phía gọi không cắt được chúng và không bỏ qua chúng.
        """
        return await asyncio.wrap_future(self.submit(caller, work, audit))

    def _settle(self, job: _Job, *, result=None, error: BaseException | None = None) -> None:
        """Kết thúc một yêu cầu đã nhận: đặt kết quả/lỗi và NHẢ chỗ của nó."""
        try:
            if error is not None:
                job.future.set_exception(error)
            else:
                job.future.set_result(result)
        except concurrent.futures.InvalidStateError:
            pass                            # đã huỷ khi còn chờ
        finally:
            with self._lock:
                self._in_flight -= 1

    # --- luồng SQL ---

    def _progress(self) -> int:
        deadline = self._deadline
        if self._stopping.is_set():
            self._interrupt_reason = ERROR_CANCELLED
            return 1
        if deadline is not None and time.monotonic() > deadline:
            self._interrupt_reason = ERROR_TIMEOUT
            return 1
        return 0

    def _open(self) -> sqlite3.Connection:
        conn = self._connect()
        try:
            conn.execute("PRAGMA query_only=ON")
            conn.set_progress_handler(self._progress, PROGRESS_STEPS)
        except BaseException:
            conn.close()
            raise
        self._count("connections_opened")
        return conn

    def _sql_loop(self) -> None:
        try:
            while True:
                try:
                    job = self._sql_jobs.get(timeout=IDLE_POLL_S)
                except queue.Empty:
                    if not threading.main_thread().is_alive():
                        break
                    continue
                if job is None:
                    break
                with self._lock:
                    self._waiting -= 1
                    self._running = True
                try:
                    self._handle(job)
                finally:
                    with self._lock:
                        self._running = False
        finally:
            conn, self._conn = self._conn, None
            if conn is not None:
                conn.close()                        # trong CHÍNH luồng đã mở nó
                self._count("connections_closed")
            self._drain_sql(QueryCancelled(ERROR_CANCELLED))
            # Không còn lần đọc nào: đóng cửa (nếu `signal_stop` chưa đóng),
            # dấu dừng nằm SAU mọi nhật ký đã nợ (FIFO). Đóng lần hai là không-làm-gì.
            with self._lock:
                self._close_handoff_locked()

    def _handle(self, job: _Job) -> None:
        if not job.future.set_running_or_notify_cancel():
            self._count("cancelled")
            self._settle(job)                       # người gọi đã thôi chờ khi còn trong hàng
            return
        if self._stopping.is_set():
            self._count("cancelled")
            self._settle(job, error=QueryCancelled(ERROR_CANCELLED))
            return
        started = time.monotonic()
        self._interrupt_reason = ""
        try:
            if self._conn is None:
                # Mở LƯỜI và trong CHÍNH luồng này; lỗi mở là lỗi của lần này,
                # lần sau thử lại đúng một lần (không vòng thử vô hạn).
                self._conn = self._open()
            conn = self._conn
            conn.execute(f"PRAGMA busy_timeout={max(1, int(self.timeout_s * 1000))}")
            queries = EvidenceQueries(conn, caller=job.caller, timeout_s=self.timeout_s)
            self._deadline = started + self.timeout_s
            try:
                value = job.work(queries)
            finally:
                self._deadline = None
        except sqlite3.OperationalError as exc:
            reason = self._interrupt_reason
            if not reason and self._stopping.is_set():
                reason = ERROR_CANCELLED            # cắt bằng `conn.interrupt()`
            if reason == ERROR_TIMEOUT:
                self._count("timed_out")
                self._settle(job, error=QueryTimeout(ERROR_TIMEOUT))
            elif reason == ERROR_CANCELLED:
                self._count("cancelled")
                self._settle(job, error=QueryCancelled(ERROR_CANCELLED))
            else:
                self._count("failed")
                self._settle(job, error=exc)
            return
        except QueryTimeout:
            self._count("timed_out")                # hạn kiểm giữa hai câu lệnh
            self._settle(job, error=QueryTimeout(ERROR_TIMEOUT))
            return
        except BaseException as exc:  # noqa: BLE001 — chuyển NGUYÊN lỗi về người gọi
            self._count("failed")
            self._settle(job, error=exc)
            return
        last = queries.audit.entries[-1] if queries.audit.entries else {}
        self._count("completed")
        # KIỂM VÀ XẾP trong CÙNG một lần giữ khoá với `_close_handoff_locked`
        # (S5-R2-QA2): hoặc nhật ký này đứng trước dấu dừng và chắc chắn được
        # chạy, hoặc cửa đã đóng và nó không bao giờ được xếp.
        with self._lock:
            open_ = self._handoff_open
            if open_ and job.audit is not None:
                # Bằng chứng ĐÃ ĐỌC: nhật ký giờ là bắt buộc. Chỗ của yêu cầu
                # vẫn được giữ cho tới khi nhật ký xong (S5-R1).
                self._audit_jobs.put((job, value, last))
                return
        if not open_:
            # Đọc xong SAU rào dừng: không nhật ký, không dữ liệu, không Store.
            self._count("fenced_after_read")
            self._count("cancelled")
            self._settle(job, error=QueryCancelled(ERROR_CANCELLED))
            return
        self._settle(job, result=(value, last))

    def _drain_sql(self, error: BaseException) -> None:
        while True:
            try:
                job = self._sql_jobs.get_nowait()
            except queue.Empty:
                return
            if job is None:
                continue
            with self._lock:
                self._waiting -= 1
            self._count("cancelled")
            if job.future.set_running_or_notify_cancel():
                self._settle(job, error=error)
            else:
                self._settle(job)

    # --- luồng nhật ký ---

    def _audit_loop(self) -> None:
        while True:
            try:
                item = self._audit_jobs.get(timeout=IDLE_POLL_S)
            except queue.Empty:
                if not threading.main_thread().is_alive() and not self._worker.is_alive():
                    break
                continue
            if item is None:
                break
            job, value, last = item
            assert job.audit is not None
            deadline = time.monotonic() + AUDIT_LOCK_TIMEOUT_S
            with self._lock:
                if self._drain_deadline is not None:
                    deadline = min(deadline, self._drain_deadline)
            self._audit_phase = AUDIT_WAITING_LOCK
            context = AuditContext(deadline, self._mark_writing)
            try:
                job.audit(value, last, context)
            except BaseException as exc:  # noqa: BLE001 — trả nguyên lỗi qua AuditFailed
                self._count("audit_failed")
                if isinstance(exc, TimeoutError) and self._audit_phase == AUDIT_WAITING_LOCK:
                    self._count("audit_lock_timeouts")
                failure = AuditFailed("audit_failed")
                failure.__cause__ = exc
                self._settle(job, error=failure)
            else:
                self._count("audited")
                self._settle(job, result=(value, last))
            finally:
                self._audit_phase = AUDIT_IDLE

    def _mark_writing(self) -> None:
        self._audit_phase = AUDIT_WRITING
