package branding

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

type color [3]float64

var (
	white = color{255, 255, 255}
	black = color{0, 0, 0}
	// the card of the sign-in pages in dark mode
	darkCard = color{0x1a, 0x1a, 0x1a}
)

const (
	// WCAG 2.2: large text and the outlines of controls, and normal text.
	minContrast     = 3
	minTextContrast = 4.5
)

// parseColor takes a checked "#rrggbb".
func parseColor(s string) color {
	var c color
	for i := range c {
		v, _ := strconv.ParseUint(s[1+2*i:3+2*i], 16, 8)
		c[i] = float64(v)
	}
	return c
}

func (c color) String() string {
	return fmt.Sprintf("#%02x%02x%02x", int(math.Round(c[0])), int(math.Round(c[1])), int(math.Round(c[2])))
}

func (c color) luminance() float64 {
	var linear [3]float64
	for i, v := range c {
		v /= 255
		if v <= 0.04045 {
			linear[i] = v / 12.92
		} else {
			linear[i] = math.Pow((v+0.055)/1.055, 2.4)
		}
	}
	return 0.2126*linear[0] + 0.7152*linear[1] + 0.0722*linear[2]
}

func contrast(a, b color) float64 {
	la, lb := a.luminance(), b.luminance()
	return (math.Max(la, lb) + 0.05) / (math.Min(la, lb) + 0.05)
}

// mix is the colour the given share of the way from a to b.
func mix(a, b color, share float64) color {
	var mixed color
	for i := range a {
		mixed[i] = a[i] + (b[i]-a[i])*share
	}
	return mixed
}

// readableOn moves c towards target until text in it is readable on background.
func readableOn(c, background, target color) color {
	for step := 0.0; step <= 1; step += 0.05 {
		if mixed := mix(c, target, step); contrast(mixed, background) >= minTextContrast {
			return mixed
		}
	}
	return target
}

// textOn is the colour of a label on a button: white unless that is too faint,
// the same rule the web UI's component library has.
func textOn(background color) color {
	if contrast(white, background) >= minContrast {
		return white
	}
	return black
}

// stylesheet overrides the colours of the sign-in pages, whose own styles come
// before it. Without any branding it is empty.
func (b *Branding) stylesheet() string {
	var css strings.Builder
	if b.PrimaryColor != "" {
		primary, secondary := parseColor(b.PrimaryColor), parseColor(b.SecondaryColor)
		fmt.Fprintf(&css, `body { background: linear-gradient(135deg, %[1]s 0%%, %[2]s 100%%); }
.brand { color: %[7]s; }
.form button, .form a.provider { background: %[1]s; color: %[3]s; }
.form button:hover, .form a.provider:hover { background: %[2]s; color: %[4]s; }
.form input:focus { border-color: %[1]s; }
.form button:focus-visible, .form a:focus-visible { outline-color: %[5]s; }
.form .back, .form footer a { color: %[5]s; }
@media (prefers-color-scheme: dark) {
.form input:focus { border-color: %[6]s; }
.form button:focus-visible, .form a:focus-visible { outline-color: %[6]s; }
.form .back, .form footer a { color: %[6]s; }
}
`, primary, secondary, textOn(primary), textOn(secondary),
			readableOn(primary, white, black), readableOn(primary, darkCard, white),
			// the name is in the middle of the gradient
			textOn(mix(primary, secondary, 0.5)))
	}
	if url := b.LogoURL(); url != "" {
		fmt.Fprintf(&css, `.brand { flex-direction: column; width: 100%%; }
.brand svg { display: none; }
.brand::before { content: ""; width: 100%%; height: 4rem; background: url("%s") center / contain no-repeat; }
`, url)
	}
	return css.String()
}
