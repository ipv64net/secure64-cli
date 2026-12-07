// Package ui is the plain terminal interface: numbered menus, questions and tables. It works in every terminal and
// over every SSH connection, and when input is piped in.
package ui

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	color bool        // ANSI colors and clearing the screen
	lines chan string // lines typed by the user; closed at end of input
	out   = os.Stdout //
	TTY   bool        // input is a terminal (someone can confirm)
	clear = "\033[H\033[2J"
)

// Init prepares input and output.
func Init() {
	if st, err := os.Stdout.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
		color = os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	}
	if st, err := os.Stdin.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
		TTY = true
	}
	lines = make(chan string)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
}

// Styles.
const (
	Bold   = "1"
	Dim    = "2"
	Red    = "31"
	Green  = "32"
	Yellow = "33"
	Blue   = "34"
	Cyan   = "36"
)

// C colors a text (unchanged without a terminal).
func C(style, s string) string {
	if !color {
		return s
	}
	return "\033[" + style + "m" + s + "\033[0m"
}

// Clear starts a new screen.
func Clear() {
	if color {
		fmt.Fprint(out, clear)
	} else {
		fmt.Fprintln(out)
	}
}

// Title prints the heading of a screen.
func Title(s string) {
	Clear()
	fmt.Fprintln(out, " "+C(Bold, s))
	fmt.Fprintln(out, " "+C(Dim, strings.Repeat("─", min(utf8.RuneCountInString(s), 76))))
}

func P(format string, a ...any) { fmt.Fprintf(out, format+"\n", a...) }

// Note prints a hint line.
func Note(s string)  { P(" %s %s", C(Cyan, "›"), s) }
func Warn(s string)  { P(" %s %s", C(Yellow, "!"), s) }
func Fail(s string)  { P(" %s %s", C(Red, "✗"), s) }
func Good(s string)  { P(" %s %s", C(Green, "✓"), s) }
func Faint(s string) { P("%s", C(Dim, s)) }

// Ask prints a question and reads one line; ok = false at end of input.
func Ask(prompt string) (string, bool) {
	fmt.Fprint(out, " "+C(Bold, prompt)+" ")
	s, ok := <-lines
	if !ok {
		fmt.Fprintln(out)
	}
	return strings.TrimSpace(s), ok
}

// Line reads one line without a prompt (piped input); ok = false at end of input.
func Line() (string, bool) {
	s, ok := <-lines
	return strings.TrimSpace(s), ok
}

// Yes asks a yes/no question; def is the answer for an empty line and at end of input.
func Yes(prompt string, def bool) bool {
	hint := T("yn_yes")
	if !def {
		hint = T("yn_no")
	}
	s, ok := Ask(prompt + " " + hint)
	if !ok || s == "" {
		return def
	}
	c := strings.ToLower(s)[0]
	return c == 'j' || c == 'y'
}

// Pause waits for Enter.
func Pause() {
	Ask(C(Dim, T("pause")))
}

// Countdown waits up to seconds for Enter and shows the remaining time; false = time ran out or input ended.
func Countdown(prompt string, seconds int) bool {
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		left := int(time.Until(deadline).Seconds() + 0.5)
		if left <= 0 {
			fmt.Fprintln(out)
			return false
		}
		if color {
			fmt.Fprintf(out, "\r %s %s ", C(Bold, prompt), C(Yellow, fmt.Sprintf("(%d s)", left)))
		} else if left == seconds {
			fmt.Fprintf(out, " %s (%d s) ", prompt, left)
		}
		select {
		case _, ok := <-lines:
			if !ok {
				fmt.Fprintln(out)
				return false
			}
			return true
		case <-tick.C:
		}
	}
}

// Num formats a number with thousands separators of the language.
func Num(n uint64) string {
	s := strconv.FormatUint(n, 10)
	sep := ","
	if Lang == "de" {
		sep = "."
	}
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteString(sep)
		}
		b.WriteRune(c)
	}
	return b.String()
}

// Bytes formats an amount of data.
func Bytes(n uint64) string {
	units := []string{"B", "kB", "MB", "GB", "TB"}
	f, i := float64(n), 0
	for f >= 1000 && i < len(units)-1 {
		f /= 1000
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d B", n)
	}
	s := strconv.FormatFloat(f, 'f', 1, 64)
	if Lang == "de" {
		s = strings.Replace(s, ".", ",", 1)
	}
	return s + " " + units[i]
}

// Ago describes how long ago something happened.
func Ago(t time.Time) string {
	if t.IsZero() {
		return T("never")
	}
	d := time.Since(t)
	switch {
	case d < 90*time.Second:
		return T("ago_now")
	case d < 90*time.Minute:
		return Tf("ago_min", int(d.Minutes()+0.5))
	case d < 36*time.Hour:
		return Tf("ago_hour", int(d.Hours()+0.5))
	}
	return Tf("ago_day", int(d.Hours()/24+0.5))
}

// Pad fills a text to a width (counted in characters, not bytes).
func Pad(s string, w int) string {
	if n := utf8.RuneCountInString(s); n < w {
		return s + strings.Repeat(" ", w-n)
	}
	return s
}
