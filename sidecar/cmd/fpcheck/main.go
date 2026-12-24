// fpcheck maintains the fingerprint database (fingerprints/technologies.json).
// It is a development tool; the image doesn't contain it.
//
//	fpcheck lint                 offline checks (run by go test too)
//	fpcheck verify [-recheck]    check every CPE against the NVD CPE dictionary,
//	                             every EOL slug against endoflife.date and every
//	                             npm name against the registry; record them in
//	                             fingerprints/verified.json
//	fpcheck npm [-only ID,...]   download the packages in npm-probes.json, run
//	                             the database over their files, require the right
//	                             technology and version, and write excerpts to
//	                             corpus/npm/
//	fpcheck capture -name N -url U -expect id=ver,...
//	                             fetch a page from a running product (see
//	                             scripts/fingerprint-lab.sh), require the
//	                             expected detections, and write corpus/lab/N.json
//	fpcheck corpus               run the database over the whole corpus
//	fpcheck show FILE...         print what the database detects in corpus files
//	fpcheck har FILE...          run the database over every response in HAR
//	                             files and print the detections as JSON
//	fpcheck field-plan [-basis B] print each technology's rules and the
//	                             literals every match contains, as JSON, for
//	                             scripts/fingerprint-field.py
//
// Run it from the sidecar directory. Set NVD_API_KEY to speed up verify.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

const (
	dbPath       = "fingerprints/technologies.json"
	verifiedPath = "fingerprints/verified.json"
	probesPath   = "fingerprints/npm-probes.json"
	corpusDir    = "fingerprints/corpus"
	fieldPath    = "fingerprints/field.json"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "lint":
		var problems []string
		problems, err = lintFiles(dbPath, verifiedPath, fieldPath, probesPath, corpusDir)
		for _, p := range problems {
			fmt.Println(p)
		}
		if err == nil && len(problems) > 0 {
			err = fmt.Errorf("%d problem(s)", len(problems))
		}
	case "verify":
		fs := flag.NewFlagSet("verify", flag.ExitOnError)
		recheck := fs.Bool("recheck", false, "check entries already in verified.json again")
		fs.Parse(args)
		err = verify(dbPath, verifiedPath, *recheck)
	case "npm":
		fs := flag.NewFlagSet("npm", flag.ExitOnError)
		only := fs.String("only", "", "comma-separated technology IDs")
		fs.Parse(args)
		err = npmProbes(dbPath, probesPath, filepath.Join(corpusDir, "npm"), *only)
	case "capture":
		fs := flag.NewFlagSet("capture", flag.ExitOnError)
		name := fs.String("name", "", "corpus file name (product-version)")
		u := fs.String("url", "", "URL to fetch")
		expect := fs.String("expect", "", "id=version,... (version * for any, empty for presence, - for must not be detected)")
		source := fs.String("source", "", "what was running, e.g. the image reference")
		fs.Parse(args)
		err = capture(dbPath, filepath.Join(corpusDir, "lab"), *name, *u, *expect, *source)
	case "corpus":
		var failures []string
		failures, err = runCorpus(dbPath, corpusDir)
		for _, f := range failures {
			fmt.Println(f)
		}
		if err == nil && len(failures) > 0 {
			err = fmt.Errorf("%d corpus failure(s)", len(failures))
		}
	case "show":
		err = show(dbPath, args)
	case "har":
		err = harScan(dbPath, args, os.Stdout)
	case "field-plan":
		fs := flag.NewFlagSet("field-plan", flag.ExitOnError)
		basis := fs.String("basis", "docs", "comma-separated bases to include, or all")
		fs.Parse(args)
		err = fieldPlan(dbPath, *basis, os.Stdout)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fpcheck:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: fpcheck lint | verify [-recheck] | npm [-only IDs] | capture -name N -url U -expect id=ver,... | corpus | show FILE... | har FILE... | field-plan [-basis B]")
	os.Exit(2)
}
