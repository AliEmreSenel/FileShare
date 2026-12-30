# Running `fileshared` on Windows

`fileshared` exposes its local IPC over a Windows named pipe with a random name, which it writes into `%LOCALAPPDATA%\fileshare\daemon.addr`, where the CLI and the app of the same user find it.

Because the daemon accesses the user's `Downloads` folder, `%APPDATA%\fileshare` configuration/state, and per-user named pipe namespace, running `fileshared` inside the user's logon session is recommended over running as `LocalSystem`.

## Option 1: Per-user scheduled task (recommended)

Register `fileshared.exe` to start at user logon in the background (with no console window):

```powershell
$action = New-ScheduledTaskAction -Execute "C:\Program Files\FileShare\fileshared.exe"
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "FileShareDaemon" -Action $action -Trigger $trigger -Settings $settings
Start-ScheduledTask -TaskName "FileShareDaemon"
```

## Option 2: Windows Service (for headless servers)

If you run `fileshared.exe` as a Windows Service under a dedicated user account (not `LocalSystem`, so it's the same as the interactive CLI/GUI user, or set explicit `--state-dir` / `--config`):

1. Use a service wrapper such as [WinSW](https://github.com/winsw/winsw) or NSSM, because `fileshared` is a standard console binary handling `Ctrl-C` / shutdown signals rather than linking `windows-service` SCM directly.
2. Configure the service account to be the user whose state folder the clients look in.
3. Ensure the service account has read/write access to:
   - Config: `%APPDATA%\fileshare\daemon.toml`
   - State: `%APPDATA%\fileshare\` (or `%LOCALAPPDATA%\fileshare\`)
   - Downloads: `%USERPROFILE%\Downloads\`

## Graceful shutdown & logs

- `fileshared` handles `Ctrl-C` / `CTRL_CLOSE_EVENT` and IPC `shutdown` requests by flushing transfer progress bitmaps to disk before exiting.
- Rotating logs are written to `<state_dir>\logs\fileshared.log*`.
