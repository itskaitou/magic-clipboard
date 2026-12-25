' Silent background launcher for The Magic Clipboard on Windows.
' Place a shortcut to this file in shell:startup (or run scripts\install.ps1).
Set shell = CreateObject("WScript.Shell")
shell.Run "pythonw.exe -m magic_clipboard serve", 0, False
