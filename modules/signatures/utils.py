try:
    import re2 as re
except ImportError:
    import re

__all__ = ["re", "script_text"]

# What AmsiInitialize is told by those whose text is no script of Windows' script engines: PowerShell's, an
# assembly the CLR loads from memory, a macro, what a WMI client asks
OTHER_ENGINES = ("powershell", "dotnet", "office_vba", "wmi")


def script_text(signature, call):
    """What JScript or VBScript ran, as it had AMSI scan it (AmsiScanBuffer): not the file's text but the
    calls the script made, with what it gave them, `IWshShell3.Run("calc", "0");`. "" for anything else."""
    if (signature.get_argument(call, "Engine") or "").lower() in OTHER_ENGINES:
        return ""
    return signature.get_argument(call, "Script") or ""
