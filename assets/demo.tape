# Run vhs assets/demo.tape at the repository root after npm run build.
Output assets/demo.gif
# Linux recording tools: VHS 2.0.1, ttyd, Chromium, FFmpeg, DejaVu Sans Mono, jq.
Set Shell bash
Set FontFamily "DejaVu Sans Mono"
Set FontSize 24
Set Width 852
Set Height 456
Set Padding 28
Set LineHeight 1.28
Set Framerate 15
Set CursorBlink false
Set Theme { "name": "Scorebook", "background": "#F6F2E8", "foreground": "#142F23", "green": "#14623A", "brightGreen": "#14623A", "red": "#9F261A", "brightRed": "#9F261A", "brightYellow": "#845006", "yellow": "#845006", "cursor": "#14623A" }
Hide
Set TypingSpeed 1ms
Type "source assets/demo.sh || exit 1; export PS1='\[\e[1;32m\]$ \[\e[0m\]'"
Enter
Sleep 400ms
Ctrl+L
Show
Set TypingSpeed 38ms
Type "# mcp-wicket test · SQL + analyze"
Enter
Type `plan "SELECT count(*) FROM orders" false`
Enter
Sleep 1.7s
Type `plan "SELECT count(*) FROM orders" true`
Enter
Sleep 1.7s
Type `plan "UPDATE orders SET total = 0" true`
Enter
Sleep 3.8s
