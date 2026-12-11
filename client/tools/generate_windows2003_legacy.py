#!/usr/bin/env python3
"""Generate a Go 1.10-compatible, Windows Server 2003 collector source.

The current collector uses Go 1.21+ conveniences and embeds YAML rules.  Go
1.10 cannot compile those APIs, so this tool creates a temporary standalone
source: rules are converted to embedded JSON and a small compatibility shim
replaces only the newer standard-library calls.  It is intentionally a build
input, never an alternate hand-maintained collector.
"""
import argparse
import json
import re
from pathlib import Path

import yaml


def replace_function(source, name, body):
    pattern = r"func " + re.escape(name) + r"\([^\n]*\) RulesFile \{.*?\n\}\n\n(?=func ruleIsEnterprise)"
    value, count = re.subn(pattern, body + "\n\n", source, count=1, flags=re.S)
    if count != 1:
        raise ValueError("unable to rewrite " + name)
    return value


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--rules", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    rules = yaml.safe_load(args.rules.read_text(encoding="utf-8"))
    rules_json = json.dumps(rules, ensure_ascii=False, separators=(",", ":"))
    source = args.source.read_text(encoding="utf-8")
    source = source.replace('\n\t_ "embed"', "")
    source = source.replace('\n\t"gopkg.in/yaml.v3"', "")
    source = source.replace('\n\t"io"', '\n\t"io"\n\t"io/ioutil"')
    source = source.replace("//go:embed services.yaml\nvar embeddedRulesYAML []byte", "var embeddedRulesYAML = []byte(" + json.dumps(rules_json, ensure_ascii=False) + ")")
    source = source.replace("yaml:\"", "json:\"")
    source = source.replace("os.ReadFile(", "legacyReadFile(")
    source = source.replace("os.ReadDir(", "legacyReadDir(")
    source = source.replace("f.ReadDir(", "legacyReadDirN(f, ")
    source = source.replace("os.UserHomeDir()", "legacyUserHomeDir()")
    source = source.replace("strings.ReplaceAll(", "legacyReplaceAll(")
    source = source.replace("strings.Cut(", "legacyCut(")
    source = source.replace("io.ReadAll(", "legacyReadAll(")
    source = source.replace("bytes.ToValidUTF8(data, []byte{0xef, 0xbf, 0xbd})", "legacyValidUTF8(data)")
    source = source.replace("\n\tdebug.SetMemoryLimit(maxGoMemoryBytes)", "")
    source = replace_function(source, "loadRules", '''func loadRules(path string) RulesFile {
\tdata := embeddedRulesYAML
\tif strings.HasSuffix(strings.ToLower(path), ".json") {
\t\tif st, err := os.Stat(path); err == nil && st.Size() > 0 && st.Size() <= maxRulesBytes {
\t\t\tif external, err := legacyReadFile(path); err == nil {
\t\t\t\tdata = external
\t\t\t}
\t\t}
\t}
\tif len(data) == 0 || int64(len(data)) > maxRulesBytes {
\t\treturn RulesFile{Categories: map[string]Category{}}
\t}
\tvar rf RulesFile
\tif err := json.Unmarshal(data, &rf); err != nil || rf.Categories == nil {
\t\treturn RulesFile{Categories: map[string]Category{}}
\t}
\treturn rf
}''')
    source = re.sub(r"func resolveRulesPath\(explicit, exeDir string\) string \{.*?\n\}\n\n(?=func loadRules)", '''func resolveRulesPath(explicit, exeDir string) string {
\tif explicit != "" && strings.HasSuffix(strings.ToLower(explicit), ".json") {
\t\treturn explicit
\t}
\tcands := []string{filepath.Join(exeDir, "services_windows2003.json"), filepath.Join(exeDir, "rules", "services_windows2003.json")}
\tfor _, c := range cands {
\t\tif fileExists(c) {
\t\t\treturn c
\t\t}
\t}
\treturn ""
}

''', source, count=1, flags=re.S)
    source += '''

// ---- Go 1.10 compatibility helpers (generated legacy build only) ----
func legacyReadFile(path string) ([]byte, error) { return ioutil.ReadFile(path) }

func legacyReadDir(path string) ([]os.FileInfo, error) {
\thandle, err := os.Open(path)
\tif err != nil { return nil, err }
\tdefer handle.Close()
\treturn handle.Readdir(-1)
}

func legacyReadDirN(handle *os.File, count int) ([]os.FileInfo, error) { return handle.Readdir(count) }

func legacyReadAll(reader io.Reader) ([]byte, error) { return ioutil.ReadAll(reader) }

func legacyReplaceAll(text, old, new string) string { return strings.Replace(text, old, new, -1) }

func legacyCut(text, separator string) (string, string, bool) {
\tif i := strings.Index(text, separator); i >= 0 {
\t\treturn text[:i], text[i+len(separator):], true
\t}
\treturn text, "", false
}

func legacyUserHomeDir() (string, error) {
\tif value := os.Getenv("USERPROFILE"); value != "" { return value, nil }
\tif drive, path := os.Getenv("HOMEDRIVE"), os.Getenv("HOMEPATH"); drive != "" || path != "" { return drive + path, nil }
\tif value := os.Getenv("HOME"); value != "" { return value, nil }
\treturn "", os.ErrNotExist
}

func legacyValidUTF8(data []byte) []byte {
\tif utf8.Valid(data) { return data }
\tvar out bytes.Buffer
\tfor len(data) > 0 {
\t\tr, size := utf8.DecodeRune(data)
\t\tif r == utf8.RuneError && size == 1 { out.WriteRune(utf8.RuneError); data = data[1:]; continue }
\t\tout.Write(data[:size]); data = data[size:]
\t}
\treturn out.Bytes()
}
'''
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(source, encoding="utf-8")


if __name__ == "__main__":
    main()
