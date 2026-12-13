package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mit = "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software"
const gpl = "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n"
const bsd3 = `Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
1. Redistributions of source code must retain the above copyright notice.
2. Redistributions in binary form must reproduce the above copyright notice.
3. Neither the name of the copyright holder nor the names of its contributors may be used.`

func TestClassify(t *testing.T) {
	for text, want := range map[string]string{
		mit:  "MIT",
		bsd3: "BSD-3-Clause",
		strings.Replace(bsd3, "3. Neither the name of the copyright holder nor the names of its contributors may be used.", "", 1): "BSD-2-Clause",
		"Apache License\nVersion 2.0, January 2004": "Apache-2.0",
		gpl:                                  "",
		"Mozilla Public License Version 2.0": "MPL-2.0",
		"Permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby granted": "ISC",
		"SQLite Is Public Domain\n\nAll of the code": "public domain",
	} {
		if got := Classify(text); got != want {
			t.Errorf("Classify(%.30q) = %q, want %q", text, got, want)
		}
	}
}

func TestCheckFailsOnUnlistedLicence(t *testing.T) {
	root := t.TempDir()
	write := func(mod, file, text string) string {
		dir := filepath.Join(root, mod)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	ok := map[string]string{"example.com/ok": write("ok", "LICENSE", mit)}
	if p := Check(ok); len(p) != 0 {
		t.Fatalf("allowed module refused: %v", p)
	}
	bad := map[string]string{
		"example.com/ok":     ok["example.com/ok"],
		"example.com/copyl":  write("copyl", "COPYING", gpl),
		"example.com/nolic":  write("nolic", "README.md", "hello"),
		"example.com/second": write("second", "LICENSE", mit),
	}
	write("second", "LICENSE.extra", gpl)
	p := Check(bad)
	if len(p) != 3 {
		t.Fatalf("problems = %v, want the GPL, the missing and the second file", p)
	}
}
