from .registry import CPP_EXTENSIONS, SOURCE_EXTENSIONS, SPECS, detect_language, get_spec, hooks_for
from .spec import Hooks, LanguageSpec, Role

__all__ = [
    "CPP_EXTENSIONS",
    "SOURCE_EXTENSIONS",
    "SPECS",
    "Hooks",
    "LanguageSpec",
    "Role",
    "detect_language",
    "get_spec",
    "hooks_for",
]
