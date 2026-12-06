"""Passive intelligence only. Retrieved evidence never authorizes actions."""
__version__ = "0.1.0"

from .api import ReadOnlyIntelligence, open_intelligence
from .mcp import ReadOnlyMCPServer
from .retrieval.query import Evidence, QueryResponse
from .service import PersistentIntelligenceService, ServiceConfig

__all__ = [
    "Evidence",
    "PersistentIntelligenceService",
    "QueryResponse",
    "ReadOnlyIntelligence",
    "ReadOnlyMCPServer",
    "ServiceConfig",
    "open_intelligence",
    "__version__",
]
