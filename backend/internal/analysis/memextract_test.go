package analysis

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// extractVol stands for Volatility: it records what it was asked and writes
// the files a plugin would dump.
type extractVol struct {
	out   string
	calls [][]string
	// unknown plugin names answer as Volatility does for a name it has not.
	unknown map[string]bool
	fail    string
	files   map[string]string
	// stdout is the table the plugin prints.
	stdout string
}

func (v *extractVol) run(_ context.Context, image, plugin string, opts ...string) ([]byte, string, error) {
	v.calls = append(v.calls, append([]string{image, plugin}, opts...))
	if v.unknown[plugin] {
		return nil, "vol: error: argument PLUGIN: invalid choice " + plugin, errors.New("exit status 2")
	}
	if v.fail != "" {
		return nil, "Traceback\n" + v.fail + "\n", errors.New("exit status 1")
	}
	for name, content := range v.files {
		if err := os.WriteFile(filepath.Join(v.out, name), []byte(content), 0o600); err != nil {
			return nil, "", err
		}
	}
	return []byte(firstNonEmpty(v.stdout, "[]")), "", nil
}

func TestRunExtract(t *testing.T) {
	ctx := context.Background()
	out := t.TempDir()
	v := &extractVol{out: out, files: map[string]string{"pid.412.sshd.0x55d0.dmp": "\x7fELF-b", "pid.412.aaa.dmp": "a"},
		unknown: map[string]bool{"linux.malware.malfind.Malfind": true}}
	if err := os.Mkdir(filepath.Join(out, "sous-dossier"), 0o700); err != nil {
		t.Fatal(err)
	}
	files, note, err := runExtract(ctx, v.run, "/x/mem.lime", extractPlans["linux"][ExtractInjected], 412, out)
	if err != nil || note != "" {
		t.Fatal(err, note)
	}
	// The older name answered, with the process and the option of the plan.
	if len(v.calls) != 2 || strings.Join(v.calls[1], " ") != "/x/mem.lime linux.malfind.Malfind --pid 412 --dump-regions" {
		t.Fatalf("calls = %v", v.calls)
	}
	if len(files) != 2 || files[0].Name != "pid.412.aaa.dmp" || files[0].Size != 1 ||
		files[0].SHA256 != "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb" || files[1].Size != 6 {
		t.Fatalf("files = %+v", files)
	}

	// A failure other than an unknown name is not retried under another.
	v = &extractVol{out: out, fail: "volatility3.framework.exceptions.UnsatisfiedException: symbols"}
	if _, _, err := runExtract(ctx, v.run, "/x/mem.lime", extractPlans["windows"][ExtractInjected], 7, out); err == nil ||
		!strings.Contains(err.Error(), "windows.malware.malfind.Malfind") || !strings.Contains(err.Error(), "UnsatisfiedException") || len(v.calls) != 1 {
		t.Fatalf("err = %v, calls = %v", err, v.calls)
	}

	// No file is a result, not an error.
	empty := t.TempDir()
	v = &extractVol{out: empty}
	if files, _, err := runExtract(ctx, v.run, "/x/mem.raw", extractPlans["windows"][ExtractFiles], 7, empty); err != nil || len(files) != 0 {
		t.Fatalf("files = %v, err = %v", files, err)
	}
	if got := strings.Join(v.calls[0], " "); got != "/x/mem.raw windows.dumpfiles.DumpFiles --pid 7" {
		t.Fatalf("call = %s", got)
	}
}

// What Volatility 2.28 prints for linux.elfs --pid 773 --dump on an Ubuntu
// 24.04 image (shortened).
const elfsOutput = `[
 {"End": 126449382227968, "File Output": "pid.773.cron.0x73014a800000.dmp", "File Path": "/usr/lib/x86_64-linux-gnu/libc.so.6", "PID": 773, "Process": "cron", "Start": 126449382064128, "__children": []},
 {"End": 102534347952128, "File Output": "pid.773.cron.0x5d412362e000.dmp", "File Path": "/usr/sbin/cron", "PID": 773, "Process": "cron", "Start": 102534347939840, "__children": []},
 {"End": 140721302048768, "File Output": "pid.773.cron.0x7ffc3b387000.dmp", "File Path": "[vdso]", "PID": 773, "Process": "cron", "Start": 140721302040576, "__children": []}
]`

func TestRunExtractExecutableAndSources(t *testing.T) {
	ctx := context.Background()
	elfs := map[string]string{"pid.773.cron.0x73014a800000.dmp": "libc", "pid.773.cron.0x5d412362e000.dmp": "cron", "pid.773.cron.0x7ffc3b387000.dmp": "vdso", "autre.dmp": "?"}

	// The executable is the lowest ELF file the process maps: the others go.
	out := t.TempDir()
	v := &extractVol{out: out, files: elfs, stdout: elfsOutput}
	files, note, err := runExtract(ctx, v.run, "/x/mem.elf", extractPlans["linux"][ExtractExe], 773, out)
	if err != nil || note != "" {
		t.Fatal(err, note)
	}
	if strings.Join(v.calls[0], " ") != "/x/mem.elf linux.elfs.Elfs --pid 773 --dump" {
		t.Fatalf("call = %v", v.calls)
	}
	if len(files) != 1 || files[0].Name != "pid.773.cron.0x5d412362e000.dmp" || files[0].Source != "/usr/sbin/cron" {
		t.Fatalf("files = %+v", files)
	}
	if left, _ := os.ReadDir(out); len(left) != 1 {
		t.Fatalf("%d files left on disk", len(left))
	}

	// Every file, with where it comes from when the plugin says it.
	out = t.TempDir()
	v = &extractVol{out: out, files: elfs, stdout: elfsOutput}
	files, _, err = runExtract(ctx, v.run, "/x/mem.elf", extractPlans["linux"][ExtractFiles], 773, out)
	if err != nil || len(files) != 4 || files[0].Name != "autre.dmp" || files[0].Source != "" || files[2].Source != "/usr/lib/x86_64-linux-gnu/libc.so.6" {
		t.Fatalf("files = %+v, err = %v", files, err)
	}

	// The plugin answers but could not write: a failure that says so, not "nothing found".
	out = t.TempDir()
	v = &extractVol{out: out, stdout: `[{"PID": 7, "ImageFileName": "lsass.exe", "File output": "Error outputting file", "__children": []}]`}
	if _, _, err := runExtract(ctx, v.run, "/x/mem.raw", extractPlans["windows"][ExtractExe], 7, out); err == nil || !strings.Contains(err.Error(), "rien pu écrire") {
		t.Fatalf("err = %v", err)
	}
	// Some written, some not: kept, with a note.
	out = t.TempDir()
	v = &extractVol{out: out, files: map[string]string{"file.0xa.0xb.DataSectionObject.x.dll.dat": "MZ"}, stdout: `[
	 {"Cache": "DataSectionObject", "FileObject": 10, "FileName": "x.dll", "Result": "file.0xa.0xb.DataSectionObject.x.dll.dat", "__children": []},
	 {"Cache": "ImageSectionObject", "FileObject": 10, "FileName": "x.dll", "Result": "Error dumping file", "__children": []}]`}
	files, note, err = runExtract(ctx, v.run, "/x/mem.raw", extractPlans["windows"][ExtractFiles], 7, out)
	if err != nil || len(files) != 1 || files[0].Source != "x.dll" || !strings.Contains(note, "1 autre") {
		t.Fatalf("files = %+v, note = %q, err = %v", files, note, err)
	}
	// A name that is a path is not one of ours.
	if d := dumpRows([]byte(`[{"File output": "../../etc/passwd", "Start": 1, "__children": []}]`)); len(d.source) != 0 || d.first != "" {
		t.Fatalf("path taken for a file name: %+v", d)
	}
	// An executable nobody named is not guessed.
	out = t.TempDir()
	v = &extractVol{out: out, files: map[string]string{"autre.dmp": "?"}}
	if files, _, err := runExtract(ctx, v.run, "/x/mem.elf", extractPlans["linux"][ExtractExe], 773, out); err != nil || len(files) != 0 {
		t.Fatalf("files = %+v, err = %v", files, err)
	}
}

func TestWatchExtract(t *testing.T) {
	room := func() error { return nil }
	watch := func(out string, maxFiles int, maxBytes int64, disk func() error) error {
		ctx, stop := context.WithCancelCause(context.Background())
		defer stop(nil)
		done := make(chan struct{})
		go func() {
			watchExtract(ctx, out, 5*time.Millisecond, maxFiles, maxBytes, disk, stop)
			close(done)
		}()
		select {
		case <-ctx.Done():
		case <-time.After(300 * time.Millisecond):
			stop(nil)
		}
		<-done
		return context.Cause(ctx)
	}
	out := t.TempDir()
	for _, name := range []string{"a.dmp", "b.dmp", "c.dmp"} {
		if err := os.WriteFile(filepath.Join(out, name), make([]byte, 1000), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var limit extractLimitError
	if err := watch(out, 2, 1<<30, room); !errors.As(err, &limit) || !strings.Contains(err.Error(), "trop volumineuse") {
		t.Fatalf("too many files: %v", err)
	}
	if err := watch(out, 10, 2500, room); !errors.As(err, &limit) {
		t.Fatalf("too many bytes: %v", err)
	}
	if err := watch(out, 10, 1<<30, func() error { return errors.New("espace disque insuffisant") }); !errors.As(err, &limit) || !strings.Contains(err.Error(), "espace disque") {
		t.Fatalf("disk full: %v", err)
	}
	// Within the limits, it lets the extraction go to its end.
	if err := watch(out, 10, 1<<30, room); errors.As(err, &limit) {
		t.Fatalf("stopped within the limits: %v", err)
	}
}

func TestExtractSupported(t *testing.T) {
	for _, osName := range []string{"windows", "linux"} {
		for _, k := range []string{ExtractExe, ExtractInjected, ExtractFiles} {
			if !ExtractSupported(osName, k) {
				t.Errorf("%s/%s not supported", osName, k)
			}
		}
	}
	if ExtractSupported("mac", ExtractExe) || ExtractSupported("linux", "tout") || ExtractSupported("", "") {
		t.Error("unknown OS or kind accepted")
	}
}
