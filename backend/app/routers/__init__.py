"""API routers for MailTrace."""
from .analyze import router as analyze_router
from .campaigns import router as campaigns_router
from .cases import router as cases_router
from .mailbox import router as mailbox_router
from .reports import router as reports_router
from .samples import router as samples_router

__all__ = [
    "analyze_router",
    "cases_router",
    "mailbox_router",
    "reports_router",
    "campaigns_router",
    "samples_router",
]
