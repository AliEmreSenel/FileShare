; Adds FileShare to Explorer's "Send to" menu. Explorer runs the app with the
; chosen files as arguments; a running instance receives them.
!macro NSIS_HOOK_POSTINSTALL
  CreateShortCut "$SENDTO\FileShare.lnk" "$INSTDIR\${MAINBINARYNAME}.exe" "" "$INSTDIR\${MAINBINARYNAME}.exe" 0
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; "Start at login" in the settings.
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "FileShare"
  Delete "$SENDTO\FileShare.lnk"
!macroend
