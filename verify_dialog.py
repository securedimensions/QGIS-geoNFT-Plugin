"""Window that follows "Verify against ledger" step by step and then shows the result."""

from qgis.PyQt.QtWidgets import QTabWidget, QTextBrowser

from . import deployment_verify, verify_progress
from .progress_dialog import ProgressDialog, esc


class VerifyDialog(ProgressDialog):
    """Opens at once on Verify against ledger. While the run lasts it shows what is read or checked, with a
    Cancel button (closing the window cancels too); at the end the Report tab shows the result."""

    def __init__(self, title, progress, on_cancel=None, parent=None):
        self._title = title
        super().__init__("Deployment verification: %s" % title, "Verifying %s against the ledger…" % title,
                         progress, on_cancel, parent, size=(760, 640))

    def _central(self):
        self.tabs = QTabWidget(self)
        self.report = QTextBrowser(self.tabs)
        self.report.setOpenExternalLinks(True)
        self.tabs.addTab(self.steps, "Progress")
        self.tabs.addTab(self.report, "Report")
        self.tabs.setTabEnabled(1, False)
        return self.tabs

    def show_report(self, report, summary=""):
        color, verdict = deployment_verify._VERDICT_TEXT[report["verdict"]]
        self._progress.close(verify_progress.VERDICT_STATE[report["verdict"]], summary or verdict)
        self._end("<h3 style='color:%s'>%s</h3>" % (color, esc(verdict)))
        self.report.setHtml(deployment_verify.report_html(report, self._title))
        self.tabs.setTabEnabled(1, True)
        self.tabs.setCurrentIndex(1)

    def show_failure(self, message, heading="Verification stopped"):
        super().show_failure(message, heading)

    def show_cancelled(self, heading="Verification cancelled"):
        super().show_cancelled(heading)
