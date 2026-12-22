# FileShare Packaging

Service definitions and platform notes for running `fileshared` in the background.

- **Linux (systemd user unit)**: [systemd/fileshared.service](systemd/fileshared.service)
  ```sh
  install -Dm644 packaging/systemd/fileshared.service ~/.config/systemd/user/fileshared.service
  systemctl --user daemon-reload
  systemctl --user enable --now fileshared.service
  ```
  It expects `fileshared` in `~/.local/bin`. Whether or not the app is open,
  desktop notifications show incoming files with Accept and Decline, how
  running transfers are getting on (with Pause and Cancel), and how they
  ended. The app's settings, or `node.notify_offers = false` and
  `node.notify_transfers = false` in the config, turn them off.
- **macOS (launchd user agent)**: [launchd/org.fileshare.daemon.plist](launchd/org.fileshare.daemon.plist)
  ```sh
  cp packaging/launchd/org.fileshare.daemon.plist ~/Library/LaunchAgents/
  launchctl load -w ~/Library/LaunchAgents/org.fileshare.daemon.plist
  ```
- **Windows**: [windows/README.md](windows/README.md)
