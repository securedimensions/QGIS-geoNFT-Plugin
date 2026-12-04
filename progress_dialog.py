"""Window that follows a longer read step by step (verify_progress.Progress), with Cancel."""

import html

from qgis.PyQt.QtCore import Qt, QTimer
from qgis.PyQt.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QLabel,
    QProgressBar,
    QTextBrowser,
    QVBoxLayout,
)

from . import verify_progress

# Redraw at least this often while a step runs, so its elapsed time keeps counting.
TICK_S = 0.5


class ProgressDialog(QDialog):
    """Opens when the read starts and shows what is read right now. Cancel (or closing the window) calls
    on_cancel while the read runs; afterwards the button is Close."""

    def __init__(self, window_title, heading, progress, on_cancel=None, parent=None, size=(640, 360)):
        super().__init__(parent)
        self._progress = progress
        self._on_cancel = on_cancel
        self._running = True
        self._drawn = None
        self._drawn_at = None
        self.setWindowTitle(window_title)
        self.resize(*size)
        layout = QVBoxLayout(self)

        self.heading = QLabel("<h3>%s</h3>" % esc(heading), self)
        self.heading.setTextFormat(Qt.TextFormat.RichText)
        self.activity = QLabel("Starting…", self)
        self.activity.setWordWrap(True)
        self.activity.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.bar = QProgressBar(self)
        self.bar.setRange(0, 1000)
        self.bar.setTextVisible(False)
        self.wallet = QLabel(self)
        self.wallet.setWordWrap(True)
        self.wallet.setStyleSheet(
            "QLabel { background: #fff8c5; color: #4d2d00; border: 1px solid #d4a72c; border-radius: 4px; padding: 6px; }")
        self.wallet.hide()
        self.steps = QTextBrowser(self)
        self.steps.setOpenLinks(False)
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel, self)
        self.buttons.rejected.connect(self.reject)

        layout.addWidget(self.heading)
        layout.addWidget(self.activity)
        layout.addWidget(self.bar)
        layout.addWidget(self.wallet)
        layout.addWidget(self._central(), 1)
        layout.addWidget(self.buttons)
        self.refresh(force=True)

    def _central(self):
        """The widget under the progress bar; the steps by default."""
        return self.steps

    @property
    def running(self):
        return self._running

    # While running

    def set_wallet_prompt(self, text):
        """Show text (the wallet prompt) above the steps, or hide it with None."""
        if text:
            self.wallet.setText(text)
            self.wallet.show()
        else:
            self.wallet.hide()

    def refresh(self, force=False):
        """Redraw when the progress changed, or every TICK_S for the elapsed times. Cheap to call often."""
        snapshot = self._progress.snapshot()
        if not force and snapshot["version"] == self._drawn and self._drawn_at is not None \
                and snapshot["now"] - self._drawn_at < TICK_S:
            return
        self._drawn, self._drawn_at = snapshot["version"], snapshot["now"]
        self.activity.setText("%s  ·  %s" % (
            verify_progress.activity_text(snapshot), verify_progress.seconds_text(snapshot["elapsed"])))
        self.bar.setValue(int(round(snapshot["fraction"] * 1000)))
        scroll = self.steps.verticalScrollBar()
        at_end = scroll.value() >= scroll.maximum() - 4
        position = scroll.value()
        self.steps.setHtml(verify_progress.progress_html(snapshot))
        # Follow new lines while the user is at the bottom; otherwise keep their place.
        scroll.setValue(scroll.maximum() if at_end and self._running else position)

    # At the end

    def show_done(self, state, text, heading, close_after_s=None):
        """End with state (verify_progress.OK, WARN, FAILED) and text; close the window after close_after_s."""
        self._progress.close(state, text)
        color = {verify_progress.OK: "#1a7f37", verify_progress.WARN: "#9a6700"}.get(state, "#c62828")
        self._end("<h3 style='color:%s'>%s</h3>" % (color, esc(heading)))
        if close_after_s is not None:
            QTimer.singleShot(int(close_after_s * 1000), self.close)

    def show_failure(self, message, heading="Stopped"):
        self._progress.close(verify_progress.FAILED, message)
        self._end("<h3 style='color:#c62828'>%s</h3>" % esc(heading))

    def show_cancelled(self, heading="Cancelled"):
        self._progress.close(verify_progress.CANCELLED)
        self._end("<h3 style='color:#57606a'>%s</h3>" % esc(heading))

    def _end(self, heading):
        self._running = False
        self.heading.setText(heading)
        self.set_wallet_prompt(None)
        self.buttons.setStandardButtons(QDialogButtonBox.StandardButton.Close)
        self.refresh(force=True)
        if self.isVisible():
            self.raise_()

    def reject(self):
        if self._running and self._on_cancel is not None:
            self._on_cancel()
        super().reject()


def esc(text):
    return html.escape("" if text is None else str(text))
