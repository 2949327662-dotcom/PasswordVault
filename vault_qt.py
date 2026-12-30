# -*- coding: utf-8 -*-
"""密码本 —— Qt 高抗锯齿 iOS 原生风格（PySide6 + AES-256-GCM）。"""
from __future__ import annotations

import base64
import ctypes
import json
import os
import random
import sys
import zlib
import uuid
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QSize, QPoint, QPointF, QRect, QRectF, QTimer, QPropertyAnimation, QEasingCurve, Property, Signal, QEvent, QSettings
from PySide6.QtGui import QColor, QFont, QFontMetrics, QIcon, QPainter, QPainterPath, QPen, QBrush, QCursor, QKeyEvent, QGuiApplication, QShortcut, QKeySequence
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QFrame, QLabel, QLineEdit, QPushButton,
    QAbstractButton, QVBoxLayout, QHBoxLayout, QGridLayout, QLayout, QDialog,
    QGraphicsDropShadowEffect, QGraphicsOpacityEffect, QListWidget, QListWidgetItem,
    QScrollArea, QMessageBox, QSizePolicy, QSpacerItem,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).parent
ICON_PATH = (Path(getattr(sys, "_MEIPASS", BASE_DIR)) / "icon.png") if getattr(sys, "frozen", False) else (BASE_DIR / "icon.png")
# 默认存到当前 Windows 用户的应用数据目录，不再和 exe 放在一起
APP_DIR = Path(os.environ.get("APPDATA") or Path.home()) / "PasswordVault"
VAULT_PATH = Path(os.environ.get("PASSWORD_VAULT_FILE", "") or (APP_DIR / "vault.dat"))
NONCE_SIZE = 12
LEGACY_CHECK_TOKEN = b"PASSWORD_VAULT_NO_MASTER_V3"
CHECK_TOKEN = b"PASSWORD_VAULT_DPAPI_V5"

EMAIL_DOMAINS = [
    "@qq.com", "@163.com", "@126.com", "@foxmail.com", "@sina.com",
    "@sohu.com", "@aliyun.com", "@yeah.net", "@139.com", "@189.cn",
    "@tom.com", "@21cn.com",
    "@gmail.com", "@outlook.com", "@hotmail.com", "@icloud.com",
    "@yahoo.com", "@live.com", "@proton.me", "@msn.com",
]

FONT_FAMILY = "Microsoft YaHei UI"
BG = "#F2F2F7"
WHITE = "#FFFFFF"
SEPARATOR = "#E4E4E9"
HAIRLINE = "#ECECF1"
SEARCH_BG = "#E2E2E7"
TEXT = "#121216"
SECONDARY = "#8A8A91"
BLUE = "#007AFF"
BLUE_HOVER = "#0068E1"
RED = "#FF3B30"
RED_HOVER = "#E62D24"


# ----------------------------- 加密与存储 -----------------------------
def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def encrypt_bytes(key: bytes, plain: bytes) -> bytes:
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(key).encrypt(nonce, plain, None)


def decrypt_bytes(key: bytes, blob: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:NONCE_SIZE], blob[NONCE_SIZE:], None)


# ----------------------------- Windows DPAPI 密钥保护 -----------------------------
class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.c_void_p)]


_DPAPI = None


def _dpapi(protect: bool, data: bytes) -> bytes:
    """用当前 Windows 用户凭据加密/解密数据密钥（DPAPI），磁盘上不出现明文密钥。"""
    global _DPAPI
    if os.name != "nt":
        raise OSError("DPAPI 仅在 Windows 上可用")
    if _DPAPI is None:
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        blob_p = ctypes.POINTER(_DataBlob)
        for fn in (crypt32.CryptProtectData, crypt32.CryptUnprotectData):
            fn.argtypes = [blob_p, ctypes.c_void_p, blob_p, ctypes.c_void_p,
                           ctypes.c_void_p, ctypes.c_uint32, blob_p]
            fn.restype = ctypes.c_int
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        _DPAPI = (crypt32, kernel32)
    crypt32, kernel32 = _DPAPI
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = _DataBlob(len(data), ctypes.addressof(buf))
    blob_out = _DataBlob()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(blob_in), None, None, None, None, 0x01, ctypes.byref(blob_out))
    if not ok:
        raise OSError(f"DPAPI {'protect' if protect else 'unprotect'} failed: {ctypes.get_last_error()}")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def create_vault(entries: list[dict] | None = None,
                 dek: bytes | None = None) -> tuple[bytes, dict]:
    """生成新格式保险箱：DEK 经 Windows DPAPI 包裹，数据用 DEK + AES-256-GCM 加密。"""
    entries = entries or []
    dek = dek or os.urandom(32)
    vault = {
        "version": 5,
        "cipher": "aes-256-gcm",
        "protect": "dpapi-user",
        "wrap": _b64(_dpapi(True, dek)),
        "check": _b64(encrypt_bytes(dek, CHECK_TOKEN)),
        "data": _b64(encrypt_bytes(dek, json.dumps(entries, ensure_ascii=False).encode("utf-8"))),
    }
    return dek, vault


def decrypt_entries(dek: bytes, vault: dict) -> list[dict]:
    if decrypt_bytes(dek, _unb64(vault["check"])) != CHECK_TOKEN:
        raise ValueError("check failed")
    entries = json.loads(decrypt_bytes(dek, _unb64(vault["data"])).decode("utf-8"))
    return entries if isinstance(entries, list) else []


def open_vault(vault: dict) -> tuple[bytes, list[dict]]:
    if not (isinstance(vault, dict) and vault.get("version") == 5
            and vault.get("protect") == "dpapi-user" and "wrap" in vault):
        raise ValueError("unsupported vault format")
    dek = _dpapi(False, _unb64(vault["wrap"]))
    if len(dek) != 32:
        raise ValueError("bad key")
    return dek, decrypt_entries(dek, vault)


def save_vault(dek: bytes, vault: dict, entries: list[dict]) -> None:
    vault["data"] = _b64(encrypt_bytes(dek, json.dumps(entries, ensure_ascii=False).encode("utf-8")))
    VAULT_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = VAULT_PATH.with_suffix(".dat.tmp")
    tmp.write_text(json.dumps(vault, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, VAULT_PATH)


def _load_legacy_pair(dat_path: Path):
    """读取旧版（明文 vault.key + vault.dat）数据。"""
    key_path = dat_path.with_name(dat_path.stem + ".key")
    if not (dat_path.exists() and key_path.exists()):
        return None
    try:
        dek = _unb64(key_path.read_text(encoding="ascii").strip())
        if len(dek) != 32:
            return None
        vault = json.loads(dat_path.read_text(encoding="utf-8"))
        if decrypt_bytes(dek, _unb64(vault["check"])) != LEGACY_CHECK_TOKEN:
            return None
        entries = json.loads(decrypt_bytes(dek, _unb64(vault["data"])).decode("utf-8"))
    except Exception:
        return None
    files = [key_path]
    if dat_path != VAULT_PATH:
        files.append(dat_path)
    return dek, entries if isinstance(entries, list) else [], files


def _migrate_legacy(dek: bytes, entries: list[dict], files: list[Path]):
    """旧版数据无感升级为 DPAPI 保护的新格式，并删除旧的明文 key / 旧数据文件。"""
    new_dek, vault = create_vault(entries, dek=dek)
    save_vault(new_dek, vault, entries)
    for f in files:
        try:
            if f.exists():
                f.unlink()
        except OSError:
            pass
    return new_dek, vault, entries


def load_or_create_state() -> tuple[bytes, dict, list[dict]]:
    """直接加载保险箱（无需输入密码）；旧版明文 key 会自动升级迁移。"""
    if VAULT_PATH.exists():
        try:
            vault = json.loads(VAULT_PATH.read_text(encoding="utf-8"))
            dek, entries = open_vault(vault)
            return dek, vault, entries
        except Exception:
            legacy = _load_legacy_pair(VAULT_PATH)
            if legacy is not None:
                return _migrate_legacy(*legacy)
            try:
                stamp = datetime.now().strftime("%Y%m%d%H%M%S")
                os.replace(VAULT_PATH, VAULT_PATH.with_name(f"{VAULT_PATH.name}.old-{stamp}"))
            except OSError:
                pass
    # 旧版数据还在程序目录：自动迁移到用户目录
    legacy_dat = BASE_DIR / "vault.dat"
    if legacy_dat != VAULT_PATH and legacy_dat.exists():
        legacy = _load_legacy_pair(legacy_dat)
        if legacy is not None:
            return _migrate_legacy(*legacy)
    dek, vault = create_vault([])
    save_vault(dek, vault, [])
    return dek, vault, []


# ----------------------------- 通用工具 -----------------------------
def make_font(px: int, bold: bool = False) -> QFont:
    f = QFont(FONT_FAMILY, px)
    f.setPixelSize(px)
    f.setBold(bold)
    f.setHintingPreference(QFont.PreferNoHinting)
    return f


def set_shadow(widget: QWidget, blur=10, offset=2, alpha=16):
    eff = QGraphicsDropShadowEffect(widget)
    eff.setBlurRadius(blur)
    eff.setOffset(0, offset)
    eff.setColor(QColor(0, 0, 0, alpha))
    widget.setGraphicsEffect(eff)


def elide(text: str, font: QFont, max_w: int) -> str:
    fm = QFontMetrics(font)
    if max_w <= 0 or fm.horizontalAdvance(text) <= max_w:
        return text
    return fm.elidedText(text, Qt.ElideRight, max_w)


def apply_card_style(widget: QWidget, radius=13):
    widget.setObjectName("iosCard")
    widget.setStyleSheet(
        f"#iosCard {{ background: {WHITE}; border: 1px solid {SEPARATOR}; border-radius: {radius}px; }}"
    )


class LinkButton(QPushButton):
    """无边框 iOS 文字按钮，支持默认隐藏（淡出）与悬停高亮。"""

    def __init__(self, text: str, color=BLUE, hover_color=BLUE_HOVER, px=13, bold=False, parent=None):
        super().__init__(text, parent)
        self._color = color
        self._hover_color = hover_color
        self.setFont(make_font(px, bold))
        self.setCursor(QCursor(Qt.PointingHandCursor))
        self.setFlat(True)
        self.setFocusPolicy(Qt.NoFocus)
        self._shown = True
        self._hover = False
        self._apply()
        self.enterEvent = lambda e: self._set_hover(True)
        self.leaveEvent = lambda e: self._set_hover(False)

    def _set_hover(self, on: bool):
        self._hover = on
        self._apply()

    def _apply(self):
        c = self._hover_color if self._hover else self._color
        if not self._shown:
            c = "transparent"
        self.setStyleSheet(
            f"QPushButton {{ color: {c}; background: transparent; border: none; padding: 2px 4px; }}"
        )

    def set_auto_visible(self, show: bool):
        """隐藏/显示按钮但保留占位，避免卡片布局跳动。"""
        self._shown = show
        self.setEnabled(show)
        self._apply()


class FlowLayout(QLayout):
    """自适应换行流式布局：窗口缩放时卡片实时重排。"""

    def __init__(self, parent=None, margin=0, spacing=12):
        super().__init__(parent)
        self._items = []
        self.setContentsMargins(margin, margin, margin, margin)
        self.setSpacing(spacing)

    def addItem(self, item):
        self._items.append(item)

    def count(self):
        return len(self._items)

    def itemAt(self, i):
        return self._items[i] if 0 <= i < len(self._items) else None

    def takeAt(self, i):
        return self._items.pop(i) if 0 <= i < len(self._items) else None

    def expandingDirections(self):
        return Qt.Orientations(Qt.Orientation(0))

    def hasHeightForWidth(self):
        return True

    def heightForWidth(self, width):
        return self._do_layout(QRect(0, 0, width, 0), True)

    def setGeometry(self, rect):
        super().setGeometry(rect)
        self._do_layout(rect, False)

    def sizeHint(self):
        return self.minimumSize()

    def minimumSize(self):
        size = QSize()
        for item in self._items:
            size = size.expandedTo(item.minimumSize())
        m = self.contentsMargins()
        return size + QSize(m.left() + m.right(), m.top() + m.bottom())

    def _do_layout(self, rect, test_only):
        left, top, right, bottom = self.getContentsMargins()
        effective = rect.adjusted(left, top, -right, -bottom)
        x, y = effective.x(), effective.y()
        line_h = 0
        spacing = self.spacing()
        for item in self._items:
            hint = item.sizeHint()
            w, h = hint.width(), hint.height()
            if x + w > effective.right() and x > effective.x():
                x = effective.x()
                y += line_h + spacing
                line_h = 0
            if not test_only:
                item.setGeometry(QRect(QPoint(x, y), QSize(w, h)))
            x += w + spacing
            line_h = max(line_h, h)
        return y + line_h - rect.y() + bottom


class IOSSwitch(QAbstractButton):
    """QPainter 抗锯齿绘制的 UISwitch。"""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setCheckable(True)
        self.setFixedSize(48, 28)
        self.setCursor(QCursor(Qt.PointingHandCursor))
        self._knob = 0.0
        self.anim = QPropertyAnimation(self, b"knob", self)
        self.anim.setDuration(160)
        self.anim.setEasingCurve(QEasingCurve.InOutCubic)
        self.toggled.connect(self._on_toggle)

    def get_knob(self):
        return self._knob

    def set_knob(self, v):
        self._knob = v
        self.update()

    knob = Property(float, get_knob, set_knob)

    def _on_toggle(self, checked):
        self.anim.stop()
        self.anim.setStartValue(self._knob)
        self.anim.setEndValue(1.0 if checked else 0.0)
        self.anim.start()

    def mousePressEvent(self, e):
        self.setChecked(not self.isChecked())

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        p.setPen(Qt.NoPen)
        p.setBrush(QColor(BLUE if self.isChecked() else "#D2D2D8"))
        p.drawRoundedRect(QRectF(0.5, 0.5, w - 1, h - 1), h / 2, h / 2)
        knob = h - 4
        x = 2 + self._knob * (w - knob - 4)
        p.setBrush(QColor(0, 0, 0, 22))
        p.drawEllipse(QRectF(x, 3, knob, knob))
        p.setBrush(QColor(WHITE))
        p.drawEllipse(QRectF(x, 2, knob, knob))


class SearchBar(QFrame):
    """iOS UISearchBar：圆角灰底 + 抗锯齿放大镜 + 一键清除。"""

    def __init__(self, on_change, parent=None):
        super().__init__(parent)
        self.setFixedHeight(38)
        self.setStyleSheet(f"QFrame {{ background: {SEARCH_BG}; border: none; border-radius: 10px; }}")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(11, 0, 8, 0)
        lay.setSpacing(8)
        lay.addWidget(_SearchIcon(self))
        self.edit = QLineEdit(self)
        self.edit.setPlaceholderText("搜索")
        self.edit.setFont(make_font(14))
        self.edit.setStyleSheet(
            f"QLineEdit {{ background: transparent; border: none; color: {TEXT}; "
            f"placeholder-text-color: {SECONDARY}; padding: 0; }}"
        )
        self.edit.textChanged.connect(self._on_text)
        lay.addWidget(self.edit, 1)
        self.clear = QPushButton("✕", self)
        self.clear.setFixedSize(18, 18)
        self.clear.setCursor(QCursor(Qt.PointingHandCursor))
        self.clear.setFont(make_font(11, True))
        self.clear.setStyleSheet(
            f"QPushButton {{ background: #AEAEB6; color: white; border: none; border-radius: 9px; }}"
        )
        self.clear.clicked.connect(lambda: self.edit.setText(""))
        self.clear.hide()
        lay.addWidget(self.clear)
        self.on_change = on_change

    def _on_text(self, _):
        self.clear.setVisible(bool(self.edit.text()))
        self.on_change()

    def text(self):
        return self.edit.text()


class _SearchIcon(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(16, 16)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(QPen(QColor(SECONDARY), 1.8, Qt.SolidLine, Qt.RoundCap))
        p.setBrush(Qt.NoBrush)
        p.drawEllipse(QRectF(2.2, 2.2, 8.5, 8.5))
        p.drawLine(QPointF(9, 9), QPointF(14, 14))


class SuggestPopup(QWidget):
    """圆角阴影邮箱后缀建议列表（不抢输入焦点，边打字边筛选）。"""

    picked = Signal(str)

    SHADOW = 12      # 四周留给阴影的透明边距
    ROW_H = 34       # 单行高度
    MAX_ROWS = 8     # 超过后内部滚动
    PAD = 4          # 卡片内边距

    def __init__(self, anchor: QWidget):
        super().__init__(anchor, Qt.Tool | Qt.FramelessWindowHint | Qt.WindowDoesNotAcceptFocus)
        self.anchor = anchor
        self._domains: list[str] = []
        self.setAttribute(Qt.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WA_ShowWithoutActivating, True)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(self.SHADOW, self.SHADOW, self.SHADOW, self.SHADOW)
        outer.setSpacing(0)

        self.card = QFrame(self)
        self.card.setObjectName("suggestCard")
        self.card.setStyleSheet(
            f"QFrame#suggestCard {{ background: {WHITE}; border: 1px solid {SEPARATOR}; border-radius: 12px; }}"
        )
        set_shadow(self.card, blur=20, offset=3, alpha=40)
        outer.addWidget(self.card)

        cl = QVBoxLayout(self.card)
        cl.setContentsMargins(self.PAD, self.PAD, self.PAD, self.PAD)
        cl.setSpacing(0)

        self.list = QListWidget(self.card)
        self.list.setFocusPolicy(Qt.NoFocus)
        self.list.setFrameShape(QFrame.NoFrame)
        self.list.setUniformItemSizes(True)
        self.list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.list.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.list.setVerticalScrollMode(QListWidget.ScrollPerPixel)
        self.list.setSelectionMode(QListWidget.SingleSelection)
        self.list.setMouseTracking(True)
        self.list.viewport().setCursor(QCursor(Qt.PointingHandCursor))
        self.list.setFont(make_font(13))
        self.list.setStyleSheet(
            "QListWidget { background: transparent; border: none; outline: none; padding: 0; }"
            f"QListWidget::item {{ padding: 0 10px; border-radius: 8px; color: {TEXT}; }}"
            f"QListWidget::item:selected {{ background: {BLUE}; color: white; }}"
            f"QListWidget::item:hover {{ background: #F0F0F5; color: {TEXT}; }}"
            f"QListWidget::item:selected:hover {{ background: {BLUE_HOVER}; color: white; }}"
            "QScrollBar:vertical { width: 6px; background: transparent; margin: 2px 1px 2px 0; }"
            "QScrollBar::handle:vertical { background: #C8C8CE; border-radius: 3px; min-height: 24px; }"
            "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }"
            "QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: transparent; }"
        )
        cl.addWidget(self.list)
        self.list.itemClicked.connect(lambda item: self.picked.emit(item.data(Qt.UserRole)))
        self.list.itemEntered.connect(self.list.setCurrentItem)

    # ---- 对外接口 ----
    def show_items(self, anchor: QWidget, domains: list[str], local: str):
        self.anchor = anchor
        self._domains = list(domains)
        self.list.blockSignals(True)
        self.list.clear()
        for d in self._domains:
            item = QListWidgetItem(f"{local}{d}" if local else d)
            item.setData(Qt.UserRole, d)
            item.setSizeHint(QSize(0, self.ROW_H))
            self.list.addItem(item)
        self.list.blockSignals(False)
        if not self._domains:
            self.hide()
            return
        self.list.setCurrentRow(0)
        self.list.scrollToTop()
        self._place(anchor)
        if not self.isVisible():
            self.show()

    def count(self) -> int:
        return self.list.count()

    def current_row(self) -> int:
        return self.list.currentRow()

    def set_current_row(self, row: int):
        row = max(0, min(row, self.list.count() - 1))
        self.list.setCurrentRow(row)
        self.list.scrollToItem(self.list.item(row))

    def current_domain(self):
        item = self.list.currentItem()
        return item.data(Qt.UserRole) if item is not None else None

    def popup_rect(self) -> QRect:
        return QRect(self.mapToGlobal(QPoint(0, 0)), self.size())

    def _place(self, anchor: QWidget):
        card_w = max(anchor.width(), 200)
        rows = min(len(self._domains), self.MAX_ROWS)
        card_h = rows * self.ROW_H + self.PAD * 2 + 2  # +2: 卡片上下边框
        self.setFixedSize(card_w + self.SHADOW * 2, card_h + self.SHADOW * 2)

        top_left = anchor.mapToGlobal(QPoint(0, 0))
        below_y = top_left.y() + anchor.height() + 4
        above_y = top_left.y() - 4 - card_h
        scr = QGuiApplication.screenAt(top_left + QPoint(anchor.width() // 2, anchor.height() // 2)) or anchor.screen()
        avail = scr.availableGeometry() if scr else QRect(0, 0, 1920, 1080)
        x = max(avail.left(), min(top_left.x(), avail.right() - card_w + 1))
        y = below_y
        if y + card_h > avail.bottom() + 1 and above_y >= avail.top():
            y = above_y
        y = max(avail.top(), min(y, avail.bottom() - card_h + 1))
        self.move(x - self.SHADOW, y - self.SHADOW)

    # ---- 生命周期 / 全局点击收起 ----
    def showEvent(self, e):
        super().showEvent(e)
        app = QApplication.instance()
        if app is not None:
            app.installEventFilter(self)

    def hideEvent(self, e):
        app = QApplication.instance()
        if app is not None:
            app.removeEventFilter(self)
        super().hideEvent(e)

    def eventFilter(self, obj, event):
        t = event.type()
        if t == QEvent.MouseButtonPress and hasattr(event, "globalPosition"):
            pos = event.globalPosition().toPoint()
            anchor_rect = QRect(self.anchor.mapToGlobal(QPoint(0, 0)), self.anchor.size())
            if not self.popup_rect().contains(pos) and not anchor_rect.contains(pos):
                self.hide()
        elif t == QEvent.WindowDeactivate and obj is self.anchor.window():
            self.hide()
        return super().eventFilter(obj, event)

    def mousePressEvent(self, e):
        # 点击卡片空白区域不关闭，避免误触
        e.accept()


# ----------------------------- 添加/编辑弹窗（iOS Sheet） -----------------------------
class EntryDialog(QDialog):
    def __init__(self, parent, entry: dict | None = None):
        super().__init__(parent)
        self.entry = entry
        self.setWindowFlags(Qt.Dialog | Qt.FramelessWindowHint)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setFixedSize(440, 340)
        self.setModal(True)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(14, 14, 14, 14)
        panel = QFrame(self)
        apply_card_style(panel, radius=16)
        set_shadow(panel, blur=24, offset=6, alpha=32)
        outer.addWidget(panel)

        root = QVBoxLayout(panel)
        root.setContentsMargins(24, 22, 24, 20)
        root.setSpacing(16)
        title = QLabel("编辑账号密码" if entry else "添加账号密码", panel)
        title.setFont(make_font(20, True))
        title.setAlignment(Qt.AlignCenter)
        root.addWidget(title)

        form = QFrame(panel)
        apply_card_style(form, radius=12)
        fl = QVBoxLayout(form)
        fl.setContentsMargins(0, 0, 0, 0)
        fl.setSpacing(0)

        self.platform = self._row(form, "平台", entry.get("platform", "") if entry else "", "输入平台或软件名称")
        fl.addWidget(self._divider(form))
        self.account = self._row(form, "账号", entry.get("account", "") if entry else "", "用户名 / 手机号 / 邮箱")
        fl.addWidget(self._divider(form))
        self.password, self.show_btn, self._pwd_visible = self._pwd_row(form, entry)
        root.addWidget(form)
        root.addStretch(1)

        foot = QHBoxLayout()
        foot.setSpacing(12)
        cancel = QPushButton("取消", panel)
        cancel.setFixedHeight(44)
        cancel.setFont(make_font(14, True))
        cancel.setCursor(QCursor(Qt.PointingHandCursor))
        cancel.setStyleSheet(
            f"QPushButton {{ background: #EBEBF0; color: {BLUE}; border: none; border-radius: 11px; }}"
            f"QPushButton:hover {{ background: #DEDEE6; }}"
        )
        save = QPushButton("保存", panel)
        save.setFixedHeight(44)
        save.setFont(make_font(14, True))
        save.setCursor(QCursor(Qt.PointingHandCursor))
        save.setStyleSheet(
            f"QPushButton {{ background: {BLUE}; color: white; border: none; border-radius: 11px; }}"
            f"QPushButton:hover {{ background: {BLUE_HOVER}; }}"
        )
        cancel.clicked.connect(self.reject)
        save.clicked.connect(self._on_save)
        foot.addWidget(cancel, 1)
        foot.addWidget(save, 1)
        root.addLayout(foot)

        self.popup = SuggestPopup(self.account)
        self.popup.picked.connect(self._apply_domain)
        self.account.textChanged.connect(self._on_account_changed)
        self.account.installEventFilter(self)
        self.platform.installEventFilter(self)
        self.password.installEventFilter(self)
        self.platform.setFocus()

    def _divider(self, parent):
        w = QWidget(parent)
        w.setFixedHeight(1)
        w.setStyleSheet(f"background: {HAIRLINE};")
        return w

    def _row(self, form, label, value, placeholder):
        row = QWidget(form)
        h = QHBoxLayout(row)
        h.setContentsMargins(14, 0, 12, 0)
        h.setSpacing(10)
        lbl = QLabel(label, row)
        lbl.setFont(make_font(13))
        lbl.setStyleSheet(f"color: {TEXT}; background: transparent;")
        lbl.setFixedWidth(42)
        edit = QLineEdit(value, row)
        edit.setPlaceholderText(placeholder)
        edit.setFont(make_font(14))
        edit.setStyleSheet(f"QLineEdit {{ background: transparent; border: none; color: {TEXT}; }}")
        h.addWidget(lbl)
        h.addWidget(edit, 1)
        form.layout().addWidget(row)
        row.setFixedHeight(50)
        return edit

    def _pwd_row(self, form, entry):
        row = QWidget(form)
        h = QHBoxLayout(row)
        h.setContentsMargins(14, 0, 12, 0)
        h.setSpacing(10)
        lbl = QLabel("密码", row)
        lbl.setFont(make_font(13))
        lbl.setStyleSheet(f"color: {TEXT}; background: transparent;")
        lbl.setFixedWidth(42)
        visible = False  # 编辑时也默认隐藏，避免明文直接出现在屏幕上
        edit = QLineEdit(entry.get("password", "") if entry else "", row)
        edit.setPlaceholderText("输入密码")
        edit.setFont(make_font(14))
        edit.setEchoMode(QLineEdit.Normal if visible else QLineEdit.Password)
        edit.setStyleSheet(f"QLineEdit {{ background: transparent; border: none; color: {TEXT}; }}")
        btn = LinkButton("隐藏" if visible else "显示", px=13, parent=row)
        btn.clicked.connect(lambda: self._toggle_pwd(edit, btn))
        btn.set_auto_visible(True)
        h.addWidget(lbl)
        h.addWidget(edit, 1)
        h.addWidget(btn)
        form.layout().addWidget(row)
        row.setFixedHeight(50)
        return edit, btn, visible

    def _toggle_pwd(self, edit, btn):
        self._pwd_visible = not self._pwd_visible
        edit.setEchoMode(QLineEdit.Normal if self._pwd_visible else QLineEdit.Password)
        btn.setText("隐藏" if self._pwd_visible else "显示")
        edit.setFocus()

    def _apply_domain(self, domain):
        text = self.account.text()
        local = text.split("@", 1)[0] if "@" in text else text
        self.account.setText(local + domain)
        self.popup.hide()
        self.account.setFocus()
        self.account.setCursorPosition(len(self.account.text()))

    def _on_account_changed(self, val):
        if val.count("@") != 1:
            self.popup.hide()
            return
        local, _, rest = val.partition("@")
        if len(rest) > 28:
            self.popup.hide()
            return
        prefix = rest.lower()
        matches = [d for d in EMAIL_DOMAINS if d[1:].startswith(prefix)]
        # 已经完整输入某个后缀（如 @qq.com）时不再挡在下面
        if not matches or any(d[1:] == prefix for d in matches):
            self.popup.hide()
            return
        if not self.account.hasFocus():
            self.popup.hide()
            return
        self.popup.show_items(self.account, matches, local)

    def _move_popup_row(self, step):
        n = self.popup.count()
        if n:
            self.popup.set_current_row((self.popup.current_row() + step) % n)

    def _pick_popup_current(self):
        domain = self.popup.current_domain()
        if domain:
            self._apply_domain(domain)

    def eventFilter(self, obj, event):
        if obj is self.account and event.type() == QEvent.KeyPress and isinstance(event, QKeyEvent):
            if self.popup.isVisible():
                if event.key() == Qt.Key_Down:
                    self._move_popup_row(1)
                    return True
                if event.key() == Qt.Key_Up:
                    self._move_popup_row(-1)
                    return True
                if event.key() in (Qt.Key_Return, Qt.Key_Enter):
                    self._pick_popup_current()
                    return True
                if event.key() == Qt.Key_Tab and not (event.modifiers() & Qt.ShiftModifier):
                    self._pick_popup_current()
                    return True
                if event.key() == Qt.Key_Escape:
                    self.popup.hide()
                    return True
        elif obj in (self.platform, self.password) and event.type() == QEvent.FocusIn:
            self.popup.hide()
        if obj in (self.platform, self.account, self.password) and event.type() == QEvent.KeyPress \
                and isinstance(event, QKeyEvent) and event.key() in (Qt.Key_Return, Qt.Key_Enter) \
                and not (obj is self.account and self.popup.isVisible()):
            # 账号框里回车优先选邮箱后缀（上面已处理），其余情况回车直接保存
            self._on_save()
            return True
        return super().eventFilter(obj, event)

    def moveEvent(self, e):
        super().moveEvent(e)
        if hasattr(self, "popup") and self.popup.isVisible():
            self.popup.hide()

    def hideEvent(self, e):
        if hasattr(self, "popup"):
            self.popup.hide()
        super().hideEvent(e)

    def _on_save(self):
        self.popup.hide()
        if not self.values[0]:
            QMessageBox.warning(self, "提示", "请输入平台")
            self.platform.setFocus(); return
        if not self.values[1]:
            QMessageBox.warning(self, "提示", "请输入账号")
            self.account.setFocus(); return
        if not self.values[2]:
            QMessageBox.warning(self, "提示", "请输入密码")
            self.password.setFocus(); return
        self.accept()

    @property
    def values(self):
        return self.platform.text().strip(), self.account.text().strip(), self.password.text()

    def mousePressEvent(self, e):
        # 允许拖动弹窗
        if e.button() == Qt.LeftButton and e.pos().y() < 60:
            self._drag = e.globalPos() - self.frameGeometry().topLeft()
        super().mousePressEvent(e)

    def mouseMoveEvent(self, e):
        if hasattr(self, "_drag") and e.buttons() & Qt.LeftButton:
            self.move(e.globalPos() - self._drag)
        super().mouseMoveEvent(e)


class ConfirmDialog(QDialog):
    """iOS 提醒式删除确认。"""

    def __init__(self, parent, title: str, message: str):
        super().__init__(parent)
        self.setWindowFlags(Qt.Dialog | Qt.FramelessWindowHint)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setFixedSize(320, 190)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(12, 12, 12, 12)
        panel = QFrame(self)
        apply_card_style(panel, radius=16)
        set_shadow(panel, blur=22, offset=5, alpha=32)
        outer.addWidget(panel)
        root = QVBoxLayout(panel)
        root.setContentsMargins(20, 22, 20, 16)
        root.setSpacing(10)
        t = QLabel(title, panel)
        t.setFont(make_font(16, True))
        t.setAlignment(Qt.AlignCenter)
        m = QLabel(message, panel)
        m.setFont(make_font(13))
        m.setStyleSheet(f"color: {SECONDARY};")
        m.setWordWrap(True)
        m.setAlignment(Qt.AlignCenter)
        root.addWidget(t)
        root.addWidget(m)
        root.addStretch(1)
        line = QWidget(panel)
        line.setFixedHeight(1)
        line.setStyleSheet(f"background: {HAIRLINE};")
        root.addWidget(line)
        row = QHBoxLayout()
        row.setSpacing(10)
        cancel = QPushButton("取消", panel)
        ok = QPushButton("删除", panel)
        for b, bg, fg in ((cancel, "#EBEBF0", BLUE), (ok, RED, WHITE)):
            b.setFixedHeight(42)
            b.setFont(make_font(14, True))
            b.setCursor(QCursor(Qt.PointingHandCursor))
            b.setStyleSheet(
                f"QPushButton {{ background: {bg}; color: {fg}; border: none; border-radius: 10px; }}"
            )
        cancel.clicked.connect(self.reject)
        ok.clicked.connect(self.accept)
        row.addWidget(cancel, 1)
        row.addWidget(ok, 1)
        root.addLayout(row)


# ----------------------------- 记录卡片 -----------------------------
class EntryCard(QFrame):
    PAD = 14
    KEY_W = 42
    BTN_W = 36

    def __init__(self, entry: dict, on_edit, on_delete, on_copy, parent=None):
        super().__init__(parent)
        self.entry = entry
        self.revealed = False
        self.global_reveal = False
        self.apply_style = apply_card_style
        apply_card_style(self, radius=13)
        set_shadow(self, blur=10, offset=2, alpha=16)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)

        fm = QFontMetrics(make_font(16, True))
        f_val = make_font(14)
        f_key = make_font(13)
        fm_val = QFontMetrics(f_val)
        fm_key = QFontMetrics(f_key)

        plat = entry.get("platform", "")
        acc = entry.get("account", "")
        self.KEY_W = max(fm_key.horizontalAdvance("账号"), fm_key.horizontalAdvance("密码")) + 12

        w_head = self.PAD * 2 + fm.horizontalAdvance(plat) + 10 + self.BTN_W * 2 + 4
        w_acc = self.PAD * 2 + self.KEY_W + 10 + fm_val.horizontalAdvance(acc) + 10 + self.BTN_W
        w_pwd = self.PAD * 2 + self.KEY_W + 10 + fm_val.horizontalAdvance("••••••") + 10 + self.BTN_W * 2 + 6
        self.card_w = max(240, min(max(w_head, w_acc, w_pwd) + 8, 520))
        self.setFixedWidth(self.card_w)

        root = QVBoxLayout(self)
        root.setContentsMargins(self.PAD, 10, self.PAD, 8)
        root.setSpacing(0)

        head = QHBoxLayout()
        head.setSpacing(6)
        self.title = QLabel(plat, self)
        self.title.setFont(make_font(16, True))
        self.title.setStyleSheet(f"color: {TEXT}; background: transparent;")
        head.addWidget(self.title, 1, Qt.AlignVCenter)
        self.edit_btn = LinkButton("编辑", px=12, parent=self)
        self.del_btn = LinkButton("删除", RED, RED_HOVER, px=12, parent=self)
        for b in (self.edit_btn, self.del_btn):
            b.set_auto_visible(False)
            b.setFixedWidth(self.BTN_W)
        self.edit_btn.clicked.connect(lambda: on_edit(entry))
        self.del_btn.clicked.connect(lambda: on_delete(entry))
        head.addWidget(self.edit_btn)
        head.addWidget(self.del_btn)
        root.addLayout(head)
        root.addSpacing(8)

        line = QWidget(self)
        line.setFixedHeight(1)
        line.setStyleSheet(f"background: {HAIRLINE};")
        root.addWidget(line)

        self.val_acc, self.copy_acc, _ = self._value_row(root, "账号", acc, False, on_copy, f_val)
        self.val_pwd, self.copy_pwd, self.eye_btn = self._value_row(root, "密码", entry.get("password", ""), True, on_copy, f_val)
        self.set_card_width(self.card_w)
        self.setMouseTracking(True)

    def _value_row(self, root, label, value, is_pwd, on_copy, f_val):
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)
        key = QLabel(label, self)
        key.setFont(make_font(13))
        key.setStyleSheet(f"color: {SECONDARY}; background: transparent;")
        key.setFixedWidth(self.KEY_W)
        val = QLabel("", self)
        val.setFont(f_val)
        val.setStyleSheet(f"color: {TEXT}; background: transparent;")
        avail = self.card_w - (self.PAD * 2 + self.KEY_W + 10 +
                               self.BTN_W * (2 if is_pwd else 1) + (6 if is_pwd else 0) + 10)
        val.setText(elide(value if not is_pwd else "••••••", f_val, avail))
        row.addWidget(key)
        row.addWidget(val, 1, Qt.AlignVCenter)
        eye = None
        if is_pwd:
            eye = LinkButton("显示", px=12, parent=self)
            eye.set_auto_visible(False)
            eye.setFixedWidth(self.BTN_W)
            eye.clicked.connect(self._toggle_reveal)
            row.addWidget(eye)
        copy = LinkButton("复制", px=12, parent=self)
        copy.setFixedWidth(self.BTN_W)
        copy.clicked.connect(lambda: on_copy(value, label))
        row.addWidget(copy)
        root.addSpacing(10)
        root.addLayout(row)
        root.addSpacing(10)
        return val, copy, eye

    def set_card_width(self, w: int):
        """窗口缩放时由主窗口统一调整卡片宽度，文字随之重新省略。"""
        self.card_w = int(w)
        self.setFixedWidth(self.card_w)
        title_avail = self.card_w - self.PAD * 2 - self.BTN_W * 2 - 10
        self.title.setText(elide(self.entry.get("platform", ""), self.title.font(), title_avail))
        acc_avail = self.card_w - (self.PAD * 2 + self.KEY_W + 10 + self.BTN_W + 10)
        self.val_acc.setText(elide(self.entry.get("account", ""), self.val_acc.font(), acc_avail))
        self._update_pwd()

    def _update_pwd(self):
        shown = self.global_reveal or self.revealed
        text = self.entry.get("password", "") if shown else "••••••"
        avail = self.card_w - (self.PAD * 2 + self.KEY_W + 10 + self.BTN_W * 2 + 6 + 10)
        self.val_pwd.setText(elide(text, self.val_pwd.font(), avail))
        if self.eye_btn:
            self.eye_btn.setText("隐藏" if self.revealed else "显示")

    def _toggle_reveal(self):
        self.revealed = not self.revealed
        self._update_pwd()

    def set_global_reveal(self, on: bool):
        self.global_reveal = on
        self._update_pwd()
        if self.eye_btn:
            self.eye_btn.set_auto_visible(not on and self.underMouse())

    def enterEvent(self, e):
        self.edit_btn.set_auto_visible(True)
        self.del_btn.set_auto_visible(True)
        if self.eye_btn:
            self.eye_btn.set_auto_visible(not self.global_reveal)
        super().enterEvent(e)

    def leaveEvent(self, e):
        self.edit_btn.set_auto_visible(False)
        self.del_btn.set_auto_visible(False)
        if self.eye_btn:
            self.eye_btn.set_auto_visible(False)
        super().leaveEvent(e)


# ----------------------------- 主窗口 -----------------------------
class VaultWindow(QMainWindow):
    def __init__(self, dek: bytes, vault: dict, entries: list[dict]):
        super().__init__()
        self.dek, self.vault, self.entries = dek, vault, entries
        self.setWindowTitle("密码本")
        self.resize(920, 640)
        self.setMinimumSize(600, 440)
        if ICON_PATH.exists():
            self.setWindowIcon(QIcon(str(ICON_PATH)))
        self.setStyleSheet(f"QMainWindow, QWidget#root {{ background: {BG}; }}")

        root = QWidget(self)
        root.setObjectName("root")
        self.setCentralWidget(root)
        outer = QVBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # 顶部白色导航栏 + iOS 大标题
        nav = QFrame(root)
        nav.setObjectName("nav")
        nav.setStyleSheet(f"#nav {{ background: {WHITE}; border-bottom: 1px solid {SEPARATOR}; }}")
        nl = QVBoxLayout(nav)
        nl.setContentsMargins(20, 10, 20, 8)
        nl.setSpacing(4)
        brand = QLabel("密码本", nav)
        brand.setFont(make_font(22, True))
        brand.setStyleSheet(f"color: {TEXT}; background: transparent;")
        self.count = QLabel("", nav)
        self.count.setFont(make_font(12))
        self.count.setStyleSheet(f"color: {SECONDARY}; background: transparent;")
        nl.addWidget(brand)
        nl.addWidget(self.count)
        outer.addWidget(nav)
        outer.addSpacing(10)

        self.search = SearchBar(self.refresh, root)
        bar = QHBoxLayout()
        bar.setContentsMargins(16, 0, 16, 0)
        bar.addWidget(self.search)
        outer.addLayout(bar)
        outer.addSpacing(4)

        self.scroll = QScrollArea(root)
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.NoFrame)
        self.scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        self.scroll.verticalScrollBar().setStyleSheet(
            "QScrollBar:vertical { width: 8px; background: transparent; }"
            "QScrollBar::handle:vertical { background: #C8C8CE; border-radius: 4px; min-height: 30px; }"
            "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }"
        )
        self.cards_host = QWidget(self.scroll)
        self.cards_host.setStyleSheet("background: transparent;")
        self.scroll.setWidget(self.cards_host)
        outer.addWidget(self.scroll, 1)

        # 底部一行：密码常显 + 最近添加 + 添加账号
        foot = QHBoxLayout()
        foot.setContentsMargins(16, 8, 16, 10)
        foot.setSpacing(10)
        self.switch = IOSSwitch(root)
        self.switch.toggled.connect(self._on_global_reveal)
        lbl = QLabel("密码常显", root)
        lbl.setFont(make_font(13))
        lbl.setStyleSheet(f"color: {TEXT}; background: transparent;")
        self.last_time = QLabel("", root)
        self.last_time.setFont(make_font(12))
        self.last_time.setStyleSheet(f"color: {SECONDARY}; background: transparent;")
        self.toast = QLabel("", root)
        self.toast.setFont(make_font(12))
        self.toast.setStyleSheet(f"color: {BLUE}; background: transparent;")
        self.add_btn = QPushButton("＋ 添加账号", root)
        self.add_btn.setFixedHeight(38)
        self.add_btn.setFont(make_font(14, True))
        self.add_btn.setCursor(QCursor(Qt.PointingHandCursor))
        self.add_btn.setStyleSheet(
            f"QPushButton {{ background: {BLUE}; color: white; border: none; border-radius: 12px; padding: 0 18px; }}"
            f"QPushButton:hover {{ background: {BLUE_HOVER}; }}"
        )
        self.add_btn.clicked.connect(self.add_entry)
        foot.addWidget(self.switch)
        foot.addWidget(lbl)
        foot.addSpacing(6)
        foot.addWidget(self.last_time)
        foot.addStretch(1)
        foot.addWidget(self.toast)
        foot.addSpacing(8)
        foot.addWidget(self.add_btn)
        outer.addLayout(foot)

        self._cards = []
        self._empty = None
        self._in_layout = False
        self._last_cols = None
        self._anims = []
        self._toast_timer = None
        self.scroll.viewport().installEventFilter(self)
        self.refresh()
        # 记住上次窗口大小/位置，下次打开不用重新拉
        geo = QSettings("PasswordVault", "PasswordVault").value("geometry")
        if geo is not None:
            self.restoreGeometry(geo)
        # 快捷键：Ctrl+F 搜索、Ctrl+N 添加、Esc 清空搜索
        QShortcut(QKeySequence("Ctrl+F"), self,
                  activated=lambda: (self.search.edit.setFocus(), self.search.edit.selectAll()))
        QShortcut(QKeySequence("Ctrl+N"), self, activated=self.add_entry)
        QShortcut(QKeySequence("Escape"), self,
                  activated=lambda: self.search.edit.setText(""))

    def closeEvent(self, e):
        QSettings("PasswordVault", "PasswordVault").setValue("geometry", self.saveGeometry())
        super().closeEvent(e)

    def eventFilter(self, obj, event):
        # 滚动区尺寸变化（拖动窗口/最大化/滚动条出现）时立即重排卡片
        if obj is self.scroll.viewport() and event.type() == QEvent.Resize:
            QTimer.singleShot(0, self._layout_cards)
        return super().eventFilter(obj, event)

    def _on_global_reveal(self, on):
        for c in self._cards:
            c.set_global_reveal(on)

    def _status(self, msg):
        self.toast.setText(msg)
        if self._toast_timer is not None:
            self._toast_timer.stop()
        self._toast_timer = QTimer(self)
        self._toast_timer.setSingleShot(True)
        self._toast_timer.timeout.connect(lambda: self.toast.setText(""))
        self._toast_timer.start(3000)

    def _clear_cards(self):
        for c in self._cards:
            c.hide()
            c.deleteLater()
        self._cards = []
        if self._empty is not None:
            self._empty.hide()
            self._empty.deleteLater()
            self._empty = None

    def _layout_cards(self):
        """响应式排布：按窗口宽度决定列数，卡片等宽填满一行，缩放时实时重排。"""
        if self._in_layout:
            return
        self._in_layout = True
        try:
            pad = 16                       # 卡片区四周留白，与搜索栏/底栏对齐
            gap = 12
            vp_w = self.scroll.viewport().width()
            avail = max(vp_w - pad * 2 - 4, 200)   # -4 给滚动条留余量
            if self._empty is not None:
                w = min(340, avail)
                self._empty.setFixedWidth(w)
                self._empty.move(pad + max(0, (avail - w) // 2), pad)
                self.cards_host.setMinimumHeight(130 + pad * 2)
                return
            min_card_w = 260
            cols = max(1, (avail + gap) // (min_card_w + gap))
            # 列数变化时卡片平滑滑到新位置；同列数拖动时实时跟随、不加延迟
            animate = (self._last_cols is not None and cols != self._last_cols
                       and self.isVisible() and bool(self._cards))
            self._last_cols = cols
            for a in self._anims:
                a.stop()
            self._anims = []
            y, row_h = pad, 0
            for row_start in range(0, len(self._cards), cols):
                row = self._cards[row_start:row_start + cols]
                n = len(row)
                # 整行严丝合缝填满，但每张宽度带一点随机差异，不那么工整；
                # 随机种子绑定记录 id + 列数，拖动时不抖，列数变了重新随机
                total_w = avail - (n - 1) * gap
                if n == cols:
                    weights = []
                    for c in row:
                        seed = zlib.crc32(f"{c.entry.get('id','')}|{cols}".encode())
                        weights.append(random.Random(seed).uniform(0.9, 1.1))
                    widths = [max(240, int(total_w * w / sum(weights))) for w in weights]
                    widths[-1] += total_w - sum(widths)
                else:
                    # 最后一行不满：保持接近其他行的宽度，左对齐
                    base = min((avail - (cols - 1) * gap) // cols, 520)
                    widths = [base] * n
                x = pad
                row_h = 0
                for c, w in zip(row, widths):
                    if c.width() != w:
                        c.set_card_width(w)
                        c.adjustSize()
                    if animate and c.pos() != QPoint(x, y):
                        anim = QPropertyAnimation(c, b"pos", self)
                        anim.setDuration(180)
                        anim.setStartValue(c.pos())
                        anim.setEndValue(QPoint(x, y))
                        anim.setEasingCurve(QEasingCurve.OutCubic)
                        anim.start()
                        self._anims.append(anim)
                    else:
                        c.move(x, y)
                    x += w + gap
                    row_h = max(row_h, c.height())
                y += row_h + gap
            y -= gap
            self.cards_host.setMinimumHeight(y + row_h + pad)
        finally:
            self._in_layout = False

    def resizeEvent(self, e):
        super().resizeEvent(e)
        QTimer.singleShot(0, self._layout_cards)

    def refresh(self):
        for a in self._anims:
            a.stop()
        self._anims = []
        self._last_cols = None
        kw = self.search.text().strip().lower()
        shown = [e for e in self.entries if not kw or kw in e.get("platform", "").lower()
                 or kw in e.get("account", "").lower()]
        self.count.setText(f"共 {len(self.entries)} 条账号密码" +
                           (f" · 筛选出 {len(shown)} 条" if kw else ""))
        revealed_ids = {c.entry.get("id") for c in self._cards if c.revealed}
        times = [e.get("updated", "") for e in self.entries if e.get("updated")]
        self.last_time.setText(f"最近添加：{max(times)}" if times else "暂无添加记录")
        self._clear_cards()
        if not shown:
            empty = QFrame(self.cards_host)
            apply_card_style(empty, radius=13)
            empty.setFixedSize(340, 130)
            l = QVBoxLayout(empty)
            t1 = QLabel("还没有保存任何账号" if not self.entries else "没有找到匹配的记录", empty)
            t1.setFont(make_font(14, True))
            t1.setAlignment(Qt.AlignCenter)
            t2 = QLabel("点击右下角「＋ 添加账号」开始保存" if not self.entries else "换个关键词试试", empty)
            t2.setFont(make_font(12))
            t2.setStyleSheet(f"color: {SECONDARY};")
            t2.setAlignment(Qt.AlignCenter)
            l.addStretch(1); l.addWidget(t1); l.addSpacing(8); l.addWidget(t2); l.addStretch(1)
            self._empty = empty
            empty.show()
        else:
            for e in shown:
                card = EntryCard(e, self.edit_entry, self.delete_entry, self.copy_value, self.cards_host)
                card.revealed = e.get("id") in revealed_ids
                card.set_global_reveal(self.switch.isChecked())
                card.show()
                card.adjustSize()
                self._cards.append(card)
        self._layout_cards()

    def _is_duplicate(self, platform, account, exclude_id=None):
        return any(e.get("id") != exclude_id
                   and e.get("platform", "").strip().lower() == platform.strip().lower()
                   and e.get("account", "").strip().lower() == account.strip().lower()
                   for e in self.entries)

    def add_entry(self):
        dlg = EntryDialog(self)
        if dlg.exec() == QDialog.Accepted:
            platform, account, password = dlg.values
            if self._is_duplicate(platform, account):
                QMessageBox.warning(self, "提示", "这个平台下已经有相同账号了，没有重复添加。")
                return
            self.entries.insert(0, {
                "id": uuid.uuid4().hex, "platform": platform, "account": account,
                "password": password, "updated": datetime.now().strftime("%Y-%m-%d %H:%M"),
            })
            save_vault(self.dek, self.vault, self.entries)
            self.refresh()
            self._status("已保存")

    def edit_entry(self, entry):
        dlg = EntryDialog(self, entry)
        if dlg.exec() == QDialog.Accepted:
            platform, account, password = dlg.values
            if self._is_duplicate(platform, account, exclude_id=entry["id"]):
                QMessageBox.warning(self, "提示", "这个平台下已经有相同账号了，没有保存修改。")
                return
            for item in self.entries:
                if item["id"] == entry["id"]:
                    item.update(platform=platform, account=account, password=password,
                                updated=datetime.now().strftime("%Y-%m-%d %H:%M"))
                    break
            save_vault(self.dek, self.vault, self.entries)
            self.refresh()
            self._status("已更新")

    def delete_entry(self, entry):
        dlg = ConfirmDialog(self, "删除账号", f"确定删除「{entry['platform']}」的这条记录吗？")
        if dlg.exec() != QDialog.Accepted:
            return
        self.entries = [e for e in self.entries if e["id"] != entry["id"]]
        save_vault(self.dek, self.vault, self.entries)
        self.refresh()
        self._status("已删除")

    def copy_value(self, value, label):
        if not value:
            return
        QApplication.clipboard().setText(value)
        self._status(f"已复制{label}，15 秒后自动清空剪贴板")
        QTimer.singleShot(15000, lambda: self._clear_clipboard(value))

    def _clear_clipboard(self, value):
        cb = QApplication.clipboard()
        if cb.text() == value:
            cb.clear()


def main():
    QApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication(sys.argv)
    app.setFont(make_font(13))
    dek, vault, entries = load_or_create_state()
    win = VaultWindow(dek, vault, entries)
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
