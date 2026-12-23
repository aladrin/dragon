package sandbox

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCgroupV2StrictAncestorDelegationAndMissingController(t *testing.T) {
	mountRoot := filepath.Join(t.TempDir(), "cgroup2")
	sliceDir := filepath.Join(mountRoot, "system.slice")
	cgRoot := filepath.Join(sliceDir, "dragon")
	if err := os.MkdirAll(cgRoot, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	for _, anc := range []string{mountRoot, sliceDir, cgRoot} {
		if err := os.WriteFile(filepath.Join(anc, "cgroup.subtree_control"), nil, 0o644); err != nil {
			t.Fatalf("touch subtree_control: %v", err)
		}
	}

	// Missing leaf cpuset.cpus knob on a strict cgroup2 mount fails cleanly without O_CREAT
	// and removes the empty leaf directory on rollback.
	_, err := applyCgroupWithMount(mountRoot, cgRoot, "proc-missing", CgroupSpec{CPUSet: "0"})
	if err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("expected missing controller error, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(cgRoot, "proc-missing")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected failed leaf cgroup dir to be rolled back, err=%v", statErr)
	}
	for _, anc := range []string{mountRoot, sliceDir, cgRoot} {
		raw, rerr := os.ReadFile(filepath.Join(anc, "cgroup.subtree_control"))
		if rerr != nil || strings.TrimSpace(string(raw)) != "+cpuset" {
			t.Fatalf("%s/cgroup.subtree_control = (%q, %v), want +cpuset", anc, string(raw), rerr)
		}
	}

	// Pre-existing kernel controller files succeed when delegated.
	okLeaf := filepath.Join(cgRoot, "proc-ok")
	if err := os.MkdirAll(okLeaf, 0o755); err != nil {
		t.Fatalf("MkdirAll okLeaf: %v", err)
	}
	for _, knob := range []string{"memory.max", "cpuset.cpus"} {
		if err := os.WriteFile(filepath.Join(okLeaf, knob), nil, 0o644); err != nil {
			t.Fatalf("touch %s: %v", knob, err)
		}
	}
	gotPath, err := applyCgroupWithMount(mountRoot, cgRoot, "proc-ok", CgroupSpec{
		MemMax: 64 << 20,
		CPUSet: "0-1",
	})
	if err != nil || gotPath != okLeaf {
		t.Fatalf("applyCgroupWithMount(proc-ok) = (%q, %v)", gotPath, err)
	}
}

func buildTestELF64(interp string, needed []string) []byte {
	le := binary.LittleEndian
	var dynstr bytes.Buffer
	dynstr.WriteByte(0)
	addStr := func(s string) uint64 {
		off := uint64(dynstr.Len())
		dynstr.WriteString(s)
		dynstr.WriteByte(0)
		return off
	}

	var dynSec bytes.Buffer
	for _, lib := range needed {
		var ent [16]byte
		le.PutUint64(ent[0:8], uint64(elf.DT_NEEDED))
		le.PutUint64(ent[8:16], addStr(lib))
		dynSec.Write(ent[:])
	}
	if len(needed) > 0 {
		var term [16]byte
		dynSec.Write(term[:])
	}

	shstr := []byte("\x00.dynstr\x00.dynamic\x00.shstrtab\x00")
	var phnum int
	if interp != "" {
		phnum++
	}
	if dynSec.Len() > 0 {
		phnum++
	}

	const ehdrSz = 64
	const phdrSz = 56
	const shdrSz = 64

	off := uint64(ehdrSz + phnum*phdrSz)
	interpBytes := []byte(interp + "\x00")
	interpOff := off
	if interp != "" {
		off += uint64(len(interpBytes))
	}
	for off%8 != 0 {
		off++
	}
	dynstrOff := off
	off += uint64(dynstr.Len())
	for off%8 != 0 {
		off++
	}
	dynOff := off
	off += uint64(dynSec.Len())
	shstrOff := off
	off += uint64(len(shstr))
	for off%8 != 0 {
		off++
	}
	shdrOff := off

	out := make([]byte, int(shdrOff)+4*shdrSz)
	copy(out[0:4], "\x7fELF")
	out[4] = byte(elf.ELFCLASS64)
	out[5] = byte(elf.ELFDATA2LSB)
	out[6] = byte(elf.EV_CURRENT)
	le.PutUint16(out[16:18], uint16(elf.ET_DYN))
	le.PutUint16(out[18:20], uint16(elf.EM_X86_64))
	le.PutUint32(out[20:24], uint32(elf.EV_CURRENT))
	if phnum > 0 {
		le.PutUint64(out[32:40], ehdrSz)
	}
	le.PutUint64(out[40:48], shdrOff)
	le.PutUint16(out[52:54], ehdrSz)
	le.PutUint16(out[54:56], phdrSz)
	le.PutUint16(out[56:58], uint16(phnum))
	le.PutUint16(out[58:60], shdrSz)
	le.PutUint16(out[60:62], 4)
	le.PutUint16(out[62:64], 3)

	pIdx := 0
	putPhdr := func(ptype elf.ProgType, pOff, pSz uint64) {
		p := out[ehdrSz+pIdx*phdrSz:]
		pIdx++
		le.PutUint32(p[0:4], uint32(ptype))
		le.PutUint32(p[4:8], uint32(elf.PF_R))
		le.PutUint64(p[8:16], pOff)
		le.PutUint64(p[32:40], pSz)
		le.PutUint64(p[40:48], pSz)
		le.PutUint64(p[48:56], 8)
	}
	if interp != "" {
		putPhdr(elf.PT_INTERP, interpOff, uint64(len(interpBytes)))
		copy(out[interpOff:], interpBytes)
	}
	if dynSec.Len() > 0 {
		putPhdr(elf.PT_DYNAMIC, dynOff, uint64(dynSec.Len()))
		copy(out[dynOff:], dynSec.Bytes())
	}
	copy(out[dynstrOff:], dynstr.Bytes())
	copy(out[shstrOff:], shstr)

	putShdr := func(idx int, nameOff uint32, stype elf.SectionType, sOff, sSz uint64, link uint32, entsz uint64) {
		s := out[int(shdrOff)+idx*shdrSz:]
		le.PutUint32(s[0:4], nameOff)
		le.PutUint32(s[4:8], uint32(stype))
		le.PutUint64(s[24:32], sOff)
		le.PutUint64(s[32:40], sSz)
		le.PutUint32(s[40:44], link)
		le.PutUint64(s[48:56], 8)
		le.PutUint64(s[56:64], entsz)
	}
	putShdr(1, 1, elf.SHT_STRTAB, dynstrOff, uint64(dynstr.Len()), 0, 0)
	if dynSec.Len() > 0 {
		putShdr(2, 9, elf.SHT_DYNAMIC, dynOff, uint64(dynSec.Len()), 1, 16)
	}
	putShdr(3, 18, elf.SHT_STRTAB, shstrOff, uint64(len(shstr)), 0, 0)
	return out
}

func TestStageChrootELFRuntimeAutodetection(t *testing.T) {
	hostRoot := t.TempDir()
	for _, d := range []string{"usr/libexec", "usr/lib"} {
		if err := os.MkdirAll(filepath.Join(hostRoot, d), 0o755); err != nil {
			t.Fatalf("MkdirAll host: %v", err)
		}
	}
	if err := os.WriteFile(filepath.Join(hostRoot, "usr/libexec/ld.so"), buildTestELF64("", nil), 0o555); err != nil {
		t.Fatalf("write ld.so: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hostRoot, "usr/lib/libc.so.99.0"), buildTestELF64("", nil), 0o444); err != nil {
		t.Fatalf("write libc.so.99.0: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hostRoot, "usr/lib/libc.so.100.2"), buildTestELF64("", []string{"libsys.so"}), 0o444); err != nil {
		t.Fatalf("write libc.so.100.2: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hostRoot, "usr/lib/libsys.so.1.0"), buildTestELF64("", nil), 0o444); err != nil {
		t.Fatalf("write libsys.so.1.0: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hostRoot, "usr/lib/libpthread.so.27.1"), buildTestELF64("", nil), 0o444); err != nil {
		t.Fatalf("write libpthread: %v", err)
	}

	stageRoot := filepath.Join(t.TempDir(), "stage")
	t.Cleanup(func() {
		_ = (CopyROStager{}).Unstage(stageRoot)
	})
	if err := os.MkdirAll(filepath.Join(stageRoot, "bin"), 0o755); err != nil {
		t.Fatalf("MkdirAll stage: %v", err)
	}
	appELF := buildTestELF64("/usr/libexec/ld.so", []string{"libc.so", "libpthread.so"})
	if err := os.WriteFile(filepath.Join(stageRoot, "bin/app"), appELF, 0o555); err != nil {
		t.Fatalf("write bin/app: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageRoot, "bin/static"), buildTestELF64("", nil), 0o555); err != nil {
		t.Fatalf("write bin/static: %v", err)
	}
	_ = os.Chmod(filepath.Join(stageRoot, "bin"), 0o555)

	// Static ELF binary incurs zero runtime loader staging.
	if err := stageChrootELFRuntime(context.Background(), hostRoot, stageRoot, "/bin/static"); err != nil {
		t.Fatalf("stageChrootELFRuntime(static): %v", err)
	}
	if _, err := os.Stat(filepath.Join(stageRoot, "usr")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected zero /usr files for static ELF, err=%v", err)
	}

	// Dynamic ELF binary stages PT_INTERP, highest versioned libc.so.100.2, transitive libsys.so.1.0, and libpthread.so.27.1.
	if err := stageChrootELFRuntime(context.Background(), hostRoot, stageRoot, "/bin/app"); err != nil {
		t.Fatalf("stageChrootELFRuntime(app): %v", err)
	}
	for _, rel := range []string{
		"usr/libexec/ld.so",
		"usr/lib/libc.so.100.2",
		"usr/lib/libsys.so.1.0",
		"usr/lib/libpthread.so.27.1",
	} {
		if _, err := os.Stat(filepath.Join(stageRoot, rel)); err != nil {
			t.Fatalf("expected staged runtime dependency %s: %v", rel, err)
		}
	}
	if _, err := os.Stat(filepath.Join(stageRoot, "usr/lib/libc.so.99.0")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected older libc.so.99.0 not to be staged")
	}
}
