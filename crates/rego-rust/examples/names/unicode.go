// Prints what Go's regular expressions know of Unicode, one class to a line:
// how the name is written once Go has made it plain, the name itself, and the
// ranges of `\p{name}` and of `(?i)\p{name}`. `main.rs` beside it turns that
// into `src/builtins/regexes/names.rs`.
package main

import (
	"fmt"
	"regexp/syntax"
	"sort"
	"strings"
	"unicode"
)

func plain(name string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "", " ", "").Replace(name))
}

func ranges(pattern string) string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		panic(err)
	}
	if re.Op == syntax.OpLiteral {
		// A class of one character is read as that character.
		return fmt.Sprintf("%X-%X", re.Rune[0], re.Rune[0])
	}
	var out []string
	for at := 0; at+1 < len(re.Rune); at += 2 {
		out = append(out, fmt.Sprintf("%X-%X", re.Rune[at], re.Rune[at+1]))
	}
	return strings.Join(out, ",")
}

func main() {
	fmt.Println("version", unicode.Version)
	names := map[string]string{}
	for name := range unicode.Categories {
		names[name] = "gc=" + name
	}
	for name := range unicode.Scripts {
		names[name] = "sc=" + name
	}
	for name, actual := range unicode.CategoryAliases {
		names[name] = "gc=" + actual
	}
	var sorted []string
	for name := range names {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	for _, name := range sorted {
		fmt.Println(plain(name), names[name], ranges(`\p{`+name+`}`), ranges(`(?i)\p{`+name+`}`))
	}
	for c := rune(0); c <= unicode.MaxRune; c++ {
		if other := unicode.SimpleFold(c); other > c {
			fmt.Printf("fold %X-%X\n", c, other)
		}
	}
}
