# Manual install

Use this checklist when a person with a Mac or Windows PC can try lagtrace. These are first-run checks of the published release. The automated [install-channel run](https://github.com/FinzyPHINZY/lagtrace/actions/workflows/install-check.yml) already tests the package managers, install scripts, and `go install` on clean hosted runners. Do not mark a manual check complete until someone has run it.

Record the date, OS version, CPU architecture, install command, `lagtrace version` output, and `diagnose` exit code for each check. Use a fresh machine or user account if possible. Keep the HTTP target on `127.0.0.1`; it needs no public service or credentials.

## macOS

**Prerequisites:** Homebrew and Python 3. Use Apple Silicon if available, since the automated install check used an Intel Mac.

1. In Terminal A, start a local HTTP server:

   ```sh
   python3 -m http.server 18765 --bind 127.0.0.1
   ```

2. In Terminal B, install the formula and check the release:

   ```sh
   brew install FinzyPHINZY/tap/lagtrace
   lagtrace version
   lagtrace diagnose http://127.0.0.1:18765/
   echo "exit code: $?"
   ```

3. Pass if `version` shows `1.0.0`, `diagnose` shows `200 OK`, and its exit code is `0`. Stop Terminal A with Ctrl+C.

If Homebrew has moved beyond `1.0.0` by the time this is run, record the version it installed. To check `v1.0.0` specifically, download the release's `install.sh` and run it with `LAGTRACE_VERSION=v1.0.0` in a fresh install directory.

## Windows

**Prerequisites:** Scoop and Windows PowerShell 5.1 or PowerShell 7. Open two PowerShell windows as the same ordinary user; administrator access is unnecessary.

1. In PowerShell A, start a local HTTP server. Leave this window open:

   ```powershell
   $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse('127.0.0.1'), 18765)
   $listener.Start()
   try {
       while ($true) {
           $client = $listener.AcceptTcpClient()
           try {
               $stream = $client.GetStream()
               $buffer = New-Object byte[] 4096
               [void]$stream.Read($buffer, 0, $buffer.Length)
               $reply = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Length: 2`r`nConnection: close`r`n`r`nOK")
               $stream.Write($reply, 0, $reply.Length)
           } finally {
               $client.Dispose()
           }
       }
   } finally {
       $listener.Stop()
   }
   ```

2. In PowerShell B, install from the bucket and check the release:

   ```powershell
   scoop bucket add lagtrace https://github.com/FinzyPHINZY/scoop-bucket
   scoop install lagtrace
   lagtrace version
   lagtrace diagnose http://127.0.0.1:18765/
   "exit code: $LASTEXITCODE"
   ```

3. Pass if `version` shows `1.0.0`, `diagnose` shows `200 OK`, and its exit code is `0`. Stop PowerShell A with Ctrl+C.

If Scoop has moved beyond `1.0.0`, record the version it installed. To check `v1.0.0` specifically, run the release's `install.ps1` with `$env:LAGTRACE_VERSION = 'v1.0.0'` and verify the installed binary directly.

## Result record

| OS and version | Architecture | Install channel | Version output | Diagnose status and exit code | Date | Tester |
| --- | --- | --- | --- | --- | --- | --- |
| macOS | Pending | Homebrew | Pending | Pending | Pending | Pending |
| Windows | Pending | Scoop | Pending | Pending | Pending | Pending |

If a step fails, keep the command and error output, remove any credentials or private hostnames, and report which step failed. A runner result is evidence of automated testing; it does not replace the manual result rows above.
