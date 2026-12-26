"""Xuất log ra thư mục do người dùng chọn, có hạn mức người dùng đặt.

Vì sao tính năng này cần cẩn thận hơn vẻ ngoài của nó: agent chạy dưới **root**,
còn đường dẫn thì đến từ giao diện. Một tiến trình root ghi file vào chỗ do
người dùng chỉ định là công thức kinh điển của leo thang đặc quyền — chỉ cần
một symlink trong đường dẫn là root ghi đè được `/etc/shadow`.

Bốn lớp chặn, và không lớp nào thừa:

1. Đường dẫn phải TUYỆT ĐỐI và phải đã tồn tại. Shield không tự tạo thư mục
   sâu trong hệ thống file hộ ai.
2. Không thành phần nào trên đường dẫn được là symlink. Kiểm bằng `os.lstat`
   từng cấp, không phải bằng `resolve()` — `resolve()` đi theo symlink rồi trả
   về đích, tức là nó GIẤU đúng thứ cần phát hiện.
3. Thư mục đích không được nằm trong danh sách cấm (thư mục hệ thống), và cũng
   không được là thư mục dữ liệu của chính Shield.
4. Mỗi thao tác (ghi, đếm, xoá theo hạn mức) tự đi lại đường dẫn từ `/` bằng
   `openat` + `O_NOFOLLOW` từng cấp (`open_directory`), rồi làm mọi việc qua
   chính fd thư mục đó. Kiểm và dùng là MỘT đối tượng: tráo thư mục hay bất kỳ
   thành phần nào thành symlink chỉ làm lần ghi hỏng, không đổi được chỗ ghi.

Hạn mức chỉ tính và chỉ xoá file DO SHIELD TẠO (khớp `shield-log-*.jsonl`).
Người dùng trỏ vào thư mục Documents của họ thì Shield không được đụng vào bất
cứ thứ gì khác trong đó.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import stat
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import IO

logger = logging.getLogger("shield.log_export")

FILE_PREFIX = "shield-log-"
FILE_SUFFIX = ".jsonl"
ROTATE_BYTES = 16 * 1024 * 1024

# Hạn mức người dùng chọn được. Trần trên có chủ ý: một hạn mức "không giới
# hạn" nghĩa là Shield tự cho phép mình lấp đầy đĩa của người khác.
QUOTA_CHOICES_MB = (256, 512, 1024, 5 * 1024, 10 * 1024, 20 * 1024, 50 * 1024)
MIN_QUOTA_MB = 64
MAX_QUOTA_MB = 200 * 1024

# Chừa lại cho hệ thống. Hạn mức người dùng đặt là trần của Shield, không phải
# lời hứa rằng đĩa còn chỗ — nếu ổ sắp đầy thì dừng ghi là hành vi đúng, kể cả
# khi hạn mức chưa chạm.
MIN_FREE_BYTES = 512 * 1024 * 1024

# Thư mục không bao giờ được nhận log, dù người dùng có gõ tay vào ô nào.
FORBIDDEN_ROOTS = (
    "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root",
    "/run", "/sbin", "/sys", "/usr", "/var/lib", "/var/log", "/var/run",
)


class ExportPathError(ValueError):
    """Đường dẫn không dùng được.

    Mang một MÃ lỗi chứ không chỉ một câu tiếng Việt. Agent không biết người
    đang nhìn màn hình chọn ngôn ngữ nào — chỉ giao diện biết. Trả về câu đã
    viết sẵn nghĩa là người dùng tiếng Anh nhận được một câu tiếng Việt, và đó
    là lỗi đã xảy ra ở đúng chỗ này trong lần dựng đầu tiên.

    `detail` là phần không dịch được (đường dẫn cụ thể, thông báo của hệ điều
    hành) và được ghép vào sau câu đã dịch.
    """

    def __init__(self, code: str, detail: str = "", message: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(message or f"{code}{': ' + detail if detail else ''}")


@dataclass(frozen=True)
class ExportConfig:
    enabled: bool = False
    directory: str = ""
    max_bytes: int = 1024 * 1024 * 1024
    include_events: bool = True
    include_alerts: bool = True

    def to_dict(self) -> dict:
        return {"enabled": self.enabled, "directory": self.directory,
                "max_bytes": self.max_bytes, "include_events": self.include_events,
                "include_alerts": self.include_alerts}

    @classmethod
    def from_dict(cls, raw: dict) -> "ExportConfig":
        try:
            megabytes = int(raw.get("max_mb", 0)) or int(raw.get("max_bytes", 0)) // (1024 ** 2)
        except (TypeError, ValueError):
            megabytes = 1024
        megabytes = max(MIN_QUOTA_MB, min(megabytes or 1024, MAX_QUOTA_MB))
        return cls(
            enabled=bool(raw.get("enabled", False)),
            directory=str(raw.get("directory", "")),
            max_bytes=megabytes * 1024 ** 2,
            include_events=bool(raw.get("include_events", True)),
            include_alerts=bool(raw.get("include_alerts", True)),
        )


def open_directory(path: Path) -> int:
    """Mở `path` từng cấp từ `/`, không theo symlink. Trả về fd (bên gọi đóng).

    `O_NOFOLLOW` trên cả đường dẫn chỉ chặn ở thành phần CUỐI; người dùng tráo
    một thư mục cha thì nó không thấy. Phải mở từng cấp mới chặn được cả hai.
    """
    flags = os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.open(path.anchor, flags | os.O_RDONLY)
    walked = Path(path.anchor)
    parts = path.parts[1:]
    try:
        for index, part in enumerate(parts):
            walked = walked / part
            access = os.O_RDONLY if index == len(parts) - 1 else os.O_PATH
            try:
                child = os.open(part, flags | access, dir_fd=descriptor)
            except FileNotFoundError as exc:
                raise ExportPathError("missing", message="thư mục chưa tồn tại — hãy tạo nó trước") from exc
            except NotADirectoryError as exc:
                # O_DIRECTORY báo ENOTDIR cho cả symlink lẫn file thường.
                if _is_link(part, descriptor):
                    raise ExportPathError("symlink", str(walked),
                                          f"đường dẫn đi qua liên kết tượng trưng: {walked}") from exc
                raise ExportPathError("not_a_directory", message="đường dẫn không phải là thư mục") from exc
            except OSError as exc:
                raise ExportPathError("unreadable", f"{walked}: {exc}", f"không đọc được {walked}: {exc}") from exc
            os.close(descriptor)
            descriptor = child
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _is_link(name: str, dir_fd: int) -> bool:
    try:
        return stat.S_ISLNK(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
    except OSError:
        return False


def validate_directory(raw_path: str, *, shield_data_dir: Path | None = None) -> Path:
    """Kiểm một đường dẫn do người dùng chọn. Ném ExportPathError kèm lý do.

    Lý do phải nói được cho người dùng, bằng tiếng người: một hộp thoại
    "đường dẫn không hợp lệ" không giúp ai sửa được gì.
    """
    text = str(raw_path or "").strip()
    if not text:
        raise ExportPathError("empty", message="chưa chọn thư mục")
    if "\x00" in text:
        raise ExportPathError("invalid_chars", message="đường dẫn chứa ký tự không hợp lệ")
    path = Path(text)
    if not path.is_absolute():
        raise ExportPathError("not_absolute", message="phải là đường dẫn tuyệt đối, bắt đầu bằng /")

    # Kiểm symlink theo TỪNG cấp bằng lstat. `Path.resolve()` đi theo symlink
    # rồi trả về đích — nó giấu đúng thứ ta cần phát hiện.
    walked = Path(path.anchor)
    for part in path.parts[1:]:
        walked = walked / part
        try:
            if os.path.islink(walked):
                raise ExportPathError("symlink", str(walked), f"đường dẫn đi qua liên kết tượng trưng: {walked}")
        except OSError as exc:
            raise ExportPathError("unreadable", f"{walked}: {exc}", f"không đọc được {walked}: {exc}") from exc

    # Kiểm BẢO MẬT trước kiểm tồn tại. Ngược lại thì `/etc/shield-logs` báo
    # "thư mục chưa tồn tại" — một lời mời tạo nó rồi thử lại, và thông báo
    # sai chỗ như vậy dạy người dùng đi đúng vào hướng nguy hiểm.
    normalised = os.path.normpath(str(path))
    for forbidden in FORBIDDEN_ROOTS:
        if normalised == forbidden:
            raise ExportPathError("system_dir", forbidden, f"không được ghi thẳng vào thư mục hệ thống {forbidden}")
        if forbidden != "/" and normalised.startswith(forbidden + "/"):
            raise ExportPathError("system_dir", forbidden, f"nằm trong thư mục hệ thống {forbidden}")

    data_dir = Path(shield_data_dir or "/var/lib/shield")
    if normalised == str(data_dir) or normalised.startswith(str(data_dir) + "/"):
        # Ghi log vào chính thư mục database nghĩa là hạn mức log ăn vào trần
        # dung lượng database, và hai cơ chế dọn dẹp sẽ giẫm lên nhau.
        raise ExportPathError("shield_data", message="không được trỏ vào thư mục dữ liệu của Shield")

    descriptor = open_directory(Path(normalised))
    try:
        if not os.access(".", os.W_OK, dir_fd=descriptor):
            raise ExportPathError("not_writable", message="Shield không có quyền ghi vào thư mục này")
    finally:
        os.close(descriptor)
    return Path(normalised)


class LogExporter:
    """Ghi log ra thư mục người dùng chọn, tự xoay vòng và tự giữ hạn mức."""

    def __init__(self, config: ExportConfig, *, shield_data_dir: Path | None = None) -> None:
        self.config = config
        self.shield_data_dir = shield_data_dir
        self.directory: Path | None = None
        self.last_error = ""
        self.last_error_code = ""
        self.last_error_detail = ""
        self.written_lines = 0
        self.dropped_lines = 0
        self._handle: IO[str] | None = None
        self._current: Path | None = None
        # Chủ của thư mục lúc được duyệt; xem `_directory_fd`.
        self._owner_uid: int | None = None
        if config.enabled and config.directory:
            try:
                self.directory = validate_directory(config.directory,
                                                    shield_data_dir=shield_data_dir)
                with self._directory_fd() as dir_fd:
                    self._owner_uid = os.fstat(dir_fd).st_uid
            except ExportPathError as exc:
                self.directory = None
                self.last_error = str(exc)
                self.last_error_code = exc.code
                self.last_error_detail = exc.detail
                logger.error("Xuất log bị tắt: %s", exc)

    @contextmanager
    def _directory_fd(self) -> Iterator[int]:
        """Fd của thư mục đích, mở lại an toàn cho TỪNG thao tác.

        Không giữ một fd suốt đời agent: người dùng xoá rồi tạo lại thư mục là
        việc bình thường, và fd cũ khi đó trỏ vào một thư mục đã chết. Đổi lại,
        thư mục mở lại phải vẫn thuộc đúng chủ lúc được duyệt.
        """
        if self.directory is None:
            raise ExportPathError("empty", message="chưa cấu hình thư mục xuất log")
        descriptor = open_directory(self.directory)
        try:
            if self._owner_uid is not None and os.fstat(descriptor).st_uid != self._owner_uid:
                raise ExportPathError("unreadable", str(self.directory),
                                      f"thư mục xuất log đã đổi chủ: {self.directory}")
            yield descriptor
        finally:
            os.close(descriptor)

    # --- ghi ---

    def write(self, record: dict) -> bool:
        """Ghi một dòng JSONL. False nếu không ghi được (đã đếm vào dropped)."""
        if self.directory is None:
            return False
        try:
            payload = json.dumps(record, ensure_ascii=False, default=str)
        except (TypeError, ValueError) as exc:
            self.dropped_lines += 1
            self.last_error = f"không tuần tự hoá được bản ghi: {exc}"
            return False

        try:
            with self._directory_fd() as dir_fd:
                if not self._space_available(len(payload) + 1, dir_fd):
                    self.dropped_lines += 1
                    return False
                handle = self._open_current(dir_fd)
                handle.write(payload + "\n")
                handle.flush()
        except (OSError, ExportPathError) as exc:
            self.dropped_lines += 1
            self.last_error = str(exc)
            self._close()
            return False
        self.written_lines += 1
        return True

    def _space_available(self, needed: int, dir_fd: int) -> bool:
        used = self._used_bytes(dir_fd)
        if used + needed > self.config.max_bytes:
            freed = self._enforce_quota(self.config.max_bytes - needed, dir_fd)
            if freed == 0 and used + needed > self.config.max_bytes:
                self.last_error = "đã chạm hạn mức và không còn file cũ để xoá"
                return False
        try:
            if shutil.disk_usage(dir_fd).free < MIN_FREE_BYTES:
                # Hạn mức là trần của Shield, không phải lời hứa còn chỗ trống.
                self.last_error = "ổ đĩa sắp đầy — tạm dừng ghi log"
                return False
        except OSError:
            pass
        return True

    def _open_current(self, dir_fd: int):
        if self._handle is not None and self._current is not None:
            try:
                # Tên trong thư mục phải vẫn là ĐÚNG inode đang mở; nếu không,
                # file đã bị xoá hoặc thư mục đã bị thay — mở file mới.
                named = os.stat(self._current.name, dir_fd=dir_fd, follow_symlinks=False)
                if named.st_size < ROTATE_BYTES and os.path.samestat(named, os.fstat(self._handle.fileno())):
                    return self._handle
            except OSError:
                pass
            self._close()
        assert self.directory is not None
        name = f"{FILE_PREFIX}{int(time.time())}{FILE_SUFFIX}"
        flags = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW
        try:
            # O_EXCL: file vừa tạo chắc chắn là của Shield.
            descriptor = os.open(name, flags | os.O_CREAT | os.O_EXCL, 0o640, dir_fd=dir_fd)
        except FileExistsError:
            # Đổi cấu hình hai lần trong một giây thì trùng tên là hợp lệ, còn
            # lại là file cài sẵn: hard link tới file hệ thống, FIFO (O_NONBLOCK
            # để không treo), hay file của người khác. Chỉ ghi tiếp file mình.
            descriptor = os.open(name, flags | os.O_NONBLOCK, dir_fd=dir_fd)
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
                os.close(descriptor)
                raise OSError(f"{name} không phải file do Shield tạo") from None
        self._current = self.directory / name
        self._handle = os.fdopen(descriptor, "a", encoding="utf-8")
        return self._handle

    def _close(self) -> None:
        if self._handle is not None:
            try:
                self._handle.close()
            except OSError:
                pass
        self._handle, self._current = None, None

    def close(self) -> None:
        self._close()

    # --- hạn mức ---

    def _own_files(self, dir_fd: int) -> list[tuple[str, int]]:
        """(tên, kích thước) của file DO SHIELD TẠO, cũ nhất trước. Người dùng
        trỏ vào thư mục Documents của họ thì Shield không được đụng vào bất cứ
        thứ gì khác trong đó."""
        found = []
        try:
            for name in os.listdir(dir_fd):
                if not (name.startswith(FILE_PREFIX) and name.endswith(FILE_SUFFIX)):
                    continue
                try:
                    info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(info.st_mode):
                    found.append((name, info.st_size))
        except OSError as exc:
            self.last_error = str(exc)
        return sorted(found)

    def _used_bytes(self, dir_fd: int) -> int:
        return sum(size for _name, size in self._own_files(dir_fd))

    def used_bytes(self) -> int:
        try:
            with self._directory_fd() as dir_fd:
                return self._used_bytes(dir_fd)
        except (OSError, ExportPathError) as exc:
            self._note_unavailable(exc)
            return 0

    def _note_unavailable(self, exc: Exception) -> None:
        # Chưa cấu hình (hoặc đã bị từ chối) thì giữ nguyên lý do gốc.
        if self.directory is not None:
            self.last_error = str(exc)

    def enforce_quota(self, target: int | None = None) -> int:
        """Xoá file CŨ NHẤT cho tới khi về dưới hạn mức. Trả về số byte đã giải phóng."""
        limit = self.config.max_bytes if target is None else target
        try:
            with self._directory_fd() as dir_fd:
                return self._enforce_quota(limit, dir_fd)
        except (OSError, ExportPathError) as exc:
            self._note_unavailable(exc)
            return 0

    def _enforce_quota(self, target: int, dir_fd: int) -> int:
        limit = max(0, target)
        files = self._own_files(dir_fd)
        used = sum(size for _name, size in files)
        freed = 0
        for name, size in files:
            if used <= limit:
                break
            if self._current is not None and name == self._current.name:
                # Không xoá file đang mở: ghi tiếp vào một inode đã bị gỡ tên
                # nghĩa là dữ liệu biến mất trong im lặng.
                continue
            try:
                os.unlink(name, dir_fd=dir_fd)
            except OSError:
                continue
            used -= size
            freed += size
        if freed:
            logger.info("Xuất log: giải phóng %.1f MB để giữ hạn mức", freed / 1024 ** 2)
        return freed

    # --- thông tin cho người dùng ---

    def stats(self, *, rate_lines_per_s: float = 0.0, average_line_bytes: int = 0) -> dict:
        """Mọi con số người dùng cần để quyết định hạn mức bao nhiêu là đủ."""
        files: list[tuple[str, int]] = []
        free = 0
        try:
            with self._directory_fd() as dir_fd:
                files = self._own_files(dir_fd)
                free = shutil.disk_usage(dir_fd).free
        except (OSError, ExportPathError) as exc:
            self._note_unavailable(exc)
        used = sum(size for _name, size in files)
        per_day = rate_lines_per_s * 86400 * max(1, average_line_bytes or 220)
        return {
            "enabled": bool(self.config.enabled),
            "active": self.directory is not None,
            "directory": str(self.directory) if self.directory else self.config.directory,
            "max_bytes": self.config.max_bytes,
            "used_bytes": used,
            "used_percent": round(100 * used / self.config.max_bytes, 1) if self.config.max_bytes else 0.0,
            "file_count": len(files),
            "oldest_file": files[0][0] if files else "",
            "newest_file": files[-1][0] if files else "",
            "disk_free_bytes": free,
            "written_lines": self.written_lines,
            "dropped_lines": self.dropped_lines,
            "bytes_per_day_estimate": int(per_day),
            # Ước tính giữ được bao nhiêu ngày. Đây là con số người dùng thật
            # sự muốn biết khi chọn hạn mức — "10 GB" không nói gì, "khoảng 12
            # ngày" thì nói rất nhiều.
            "days_retained_estimate": round(self.config.max_bytes / per_day, 1) if per_day > 0 else None,
            "last_error": self.last_error,
            "last_error_code": self.last_error_code,
            "last_error_detail": self.last_error_detail,
        }
