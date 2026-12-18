; Установщик gias для Windows (NSIS, Tauri): служба gias ставится и снимается вместе с окном.
; gias.exe (служба) лежит рядом с gias-app.exe в $INSTDIR.

!macro NSIS_HOOK_PREINSTALL
  ; обновление: остановить службу, чтобы заменить gias.exe. Kill switch остаётся (фильтры
  ; постоянные): интернета без VPN на время обновления нет, установщику он и не нужен.
  nsExec::ExecToLog 'sc.exe stop gias'
  Pop $0
  Sleep 2000
!macroend

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Устанавливаю службу gias…"
  ; --user: ключ доступа к службе — пользователю, который запустил установку.
  ; Имя читается при установке: $%USERNAME% подставился бы при сборке (имя машины CI).
  ReadEnvStr $1 USERNAME
  nsExec::ExecToLog '"$INSTDIR\gias.exe" service install --user "$1"'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION|MB_OK "Служба gias не установилась (код $0).$\r$\nОткройте gias — окно предложит установить её заново."
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DetailPrint "Удаляю службу gias…"
  ; снимает kill switch и удаляет службу; настройки и подписка остаются в %ProgramData%\gias
  nsExec::ExecToLog '"$INSTDIR\gias.exe" service uninstall'
  Pop $0
  ; служба не удалилась (например, не снялся kill switch) — не удалять gias.exe: им снимают
  ; kill switch, а без него фильтры остались бы и интернета не было бы
  ${If} $0 != 0
    MessageBox MB_ICONSTOP|MB_OK "Не удалось снять kill switch и удалить службу gias (код $0). Удаление прервано, чтобы не остаться без интернета.$\r$\nПопробуйте ещё раз или выполните в терминале от имени администратора:$\r$\n$\"$INSTDIR\gias.exe$\" killswitch off"
    Abort
  ${EndIf}
!macroend
