; Runs before the files are removed, but not when a new version replaces this one.
; The engine is shared with the CLI: it is only offered for removal when nothing else uses it.
!macro NSIS_HOOK_PREUNINSTALL
  ${If} $UpdateMode <> 1
    ExecWait '"$INSTDIR\${MAINBINARYNAME}.exe" --leave-engine' $0
    ${If} $0 = 10
      MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "No other program uses the AutoRecon engine (C:\Tools\AutoRecon). Remove it too?$\r$\n$\r$\nYour results, settings and added plugins are kept." /SD IDNO IDNO keep_engine
      ExecWait '"$INSTDIR\${MAINBINARYNAME}.exe" --remove-engine' $0
      ${If} $0 <> 0
        MessageBox MB_OK|MB_ICONEXCLAMATION "Part of the engine could not be removed because it is in use. You can delete C:\Tools\AutoRecon yourself." /SD IDOK
      ${EndIf}
      keep_engine:
    ${EndIf}
  ${EndIf}
!macroend
