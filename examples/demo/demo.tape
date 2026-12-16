Output assets/demo.gif

Set Shell bash
Set FontSize 16
Set Width 1100
Set Height 600
Set Theme "Catppuccin Mocha"
Set TypingSpeed 40ms

Hide
Type "export LAB_CA=examples/lab/bin/ca.pem PATH=$PWD/dist:$PATH PS1='$ '"
Enter
Type "clear"
Enter
Show

Type "lagtrace diagnose --cacert $LAB_CA https://127.0.0.1:18081/"
Sleep 500ms
Enter
Sleep 3s
Sleep 2s
