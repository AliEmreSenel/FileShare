# FileShare Packaging

Service definitions and platform notes for running `fileshared` in the background.

- **Linux (systemd user unit)**: [systemd/fileshared.service](systemd/fileshared.service)
  ```sh
  install -Dm644 packaging/systemd/fileshared.service ~/.config/systemd/user/fileshared.service
  systemctl --user daemon-reload
  systemctl --user enable --now fileshared.service
  ```
- **macOS (launchd user agent)**: [launchd/org.fileshare.daemon.plist](launchd/org.fileshare.daemon.plist)
  ```sh
  cp packaging/launchd/org.fileshare.daemon.plist ~/Library/LaunchAgents/
  launchctl load -w ~/Library/LaunchAgents/org.fileshare.daemon.plist
  ```
- **Windows**: [windows/README.md](windows/README.md)
