// Package p9 implements a zero-dependency Plan 9 9P2000 wire codec,
// concurrent multiplexed server, and pipelined client.
package p9

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// Version9P2000 is the base protocol version negotiated by dragon.
	Version9P2000  = "9P2000"
	VersionUnknown = "unknown"

	// Wire framing dimensions.
	HeaderSize = 7  // size[4] + type[1] + tag[2]
	IOHdrSize  = 24 // Plan 9 IOHDRSZ: msize - IOHdrSize is max read/write payload
	QidSize    = 13 // type[1] + vers[4] + path[8]
	minDirBody = 47 // fixed Dir fields + 4 empty 2-byte string headers

	// Negotiated frame size bounds.
	MinMSize     uint32 = 256
	DefaultMSize uint32 = 1 << 20  // 1 MiB default negotiated frame ceiling
	MaxMSize     uint32 = 16 << 20 // 16 MiB hard defensive allocation ceiling

	// DefaultPipelineWindow is the default number of concurrent Tread tags
	// issued during pipelined large-file transfers.
	DefaultPipelineWindow = 16

	// MaxWelem is the 9P2000 maximum number of walk elements per Twalk message.
	MaxWelem = 16

	// Reserved tag and fid sentinels.
	NoTag uint16 = 0xFFFF
	NoFid uint32 = 0xFFFFFFFF
)

// 9P2000 message type identifiers (Plan 9 fcall.h).
const (
	TypeTversion uint8 = 100
	TypeRversion uint8 = 101
	TypeTauth    uint8 = 102
	TypeRauth    uint8 = 103
	TypeTattach  uint8 = 104
	TypeRattach  uint8 = 105
	TypeTerror   uint8 = 106 // Illegal on wire
	TypeRerror   uint8 = 107
	TypeTflush   uint8 = 108
	TypeRflush   uint8 = 109
	TypeTwalk    uint8 = 110
	TypeRwalk    uint8 = 111
	TypeTopen    uint8 = 112
	TypeRopen    uint8 = 113
	TypeTcreate  uint8 = 114
	TypeRcreate  uint8 = 115
	TypeTread    uint8 = 116
	TypeRread    uint8 = 117
	TypeTwrite   uint8 = 118
	TypeRwrite   uint8 = 119
	TypeTclunk   uint8 = 120
	TypeRclunk   uint8 = 121
	TypeTremove  uint8 = 122
	TypeRremove  uint8 = 123
	TypeTstat    uint8 = 124
	TypeRstat    uint8 = 125
	TypeTwstat   uint8 = 126
	TypeRwstat   uint8 = 127
)

// Qid.Type bit flags.
const (
	QTDIR     uint8 = 0x80
	QTAPPEND  uint8 = 0x40
	QTEXCL    uint8 = 0x20
	QTMOUNT   uint8 = 0x10
	QTAUTH    uint8 = 0x08
	QTTMP     uint8 = 0x04
	QTSYMLINK uint8 = 0x02
	QTFILE    uint8 = 0x00
)

// Dir.Mode upper permission/attribute bits.
const (
	DMDIR     uint32 = 0x80000000
	DMAPPEND  uint32 = 0x40000000
	DMEXCL    uint32 = 0x20000000
	DMMOUNT   uint32 = 0x10000000
	DMAUTH    uint32 = 0x08000000
	DMTMP     uint32 = 0x04000000
	DMSYMLINK uint32 = 0x02000000
)

// Open and Create mode flags.
const (
	OREAD   uint8 = 0
	OWRITE  uint8 = 1
	ORDWR   uint8 = 2
	OEXEC   uint8 = 3
	OTRUNC  uint8 = 0x10
	OCEXEC  uint8 = 0x20
	ORCLOSE uint8 = 0x40
)

var (
	// ErrFrameTooLarge indicates a message exceeds the negotiated msize ceiling.
	ErrFrameTooLarge = errors.New("p9: frame exceeds msize")
	// ErrMalformedFrame indicates invalid or truncated 9P2000 wire framing.
	ErrMalformedFrame = errors.New("p9: malformed frame")
)

// ServerError represents an Rerror response returned by a 9P2000 peer.
type ServerError struct {
	Ename string
}

func (e *ServerError) Error() string {
	return e.Ename
}

// Qid uniquely identifies a file or directory on a 9P2000 server.
type Qid struct {
	Type uint8
	Vers uint32
	Path uint64
}

func putQid(b []byte, q Qid) {
	b[0] = q.Type
	binary.LittleEndian.PutUint32(b[1:5], q.Vers)
	binary.LittleEndian.PutUint64(b[5:13], q.Path)
}

func getQid(b []byte) (Qid, []byte, error) {
	if len(b) < QidSize {
		return Qid{}, nil, ErrMalformedFrame
	}
	q := Qid{
		Type: b[0],
		Vers: binary.LittleEndian.Uint32(b[1:5]),
		Path: binary.LittleEndian.Uint64(b[5:13]),
	}
	return q, b[QidSize:], nil
}

// Dir represents a 9P2000 stat(5) directory entry.
type Dir struct {
	Type   uint16
	Dev    uint32
	Qid    Qid
	Mode   uint32
	Atime  uint32
	Mtime  uint32
	Length uint64
	Name   string
	UID    string
	GID    string
	MUID   string
}

// DontTouchDir returns a Dir populated with 9P2000 stat(5) "don't-touch" values
// suitable for selective Twstat updates.
func DontTouchDir() Dir {
	return Dir{
		Type:   ^uint16(0),
		Dev:    ^uint32(0),
		Qid:    Qid{Type: ^uint8(0), Vers: ^uint32(0), Path: ^uint64(0)},
		Mode:   ^uint32(0),
		Atime:  ^uint32(0),
		Mtime:  ^uint32(0),
		Length: ^uint64(0),
	}
}

func (d Dir) bodySize() (int, error) {
	for _, s := range []string{d.Name, d.UID, d.GID, d.MUID} {
		if len(s) > 0xFFFF {
			return 0, fmt.Errorf("p9: string exceeds uint16 max (%d bytes)", len(s))
		}
	}
	inner := minDirBody + len(d.Name) + len(d.UID) + len(d.GID) + len(d.MUID)
	if inner > 0xFFFD {
		return 0, fmt.Errorf("p9: Dir entry too large (%d bytes)", inner)
	}
	return inner, nil
}

// WireSize returns the encoded wire byte length of d (including its 2-byte size prefix).
func (d Dir) WireSize() (int, error) {
	inner, err := d.bodySize()
	if err != nil {
		return 0, err
	}
	return 2 + inner, nil
}

// MarshalBinary encodes d into 9P2000 stat(5) format (`size[2]` followed by `size` bytes).
func (d Dir) MarshalBinary() ([]byte, error) {
	inner, err := d.bodySize()
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 2+inner)
	binary.LittleEndian.PutUint16(buf[0:2], uint16(inner))
	binary.LittleEndian.PutUint16(buf[2:4], d.Type)
	binary.LittleEndian.PutUint32(buf[4:8], d.Dev)
	putQid(buf[8:21], d.Qid)
	binary.LittleEndian.PutUint32(buf[21:25], d.Mode)
	binary.LittleEndian.PutUint32(buf[25:29], d.Atime)
	binary.LittleEndian.PutUint32(buf[29:33], d.Mtime)
	binary.LittleEndian.PutUint64(buf[33:41], d.Length)
	pos := 41
	pos += putStrUnchecked(buf[pos:], d.Name)
	pos += putStrUnchecked(buf[pos:], d.UID)
	pos += putStrUnchecked(buf[pos:], d.GID)
	_ = putStrUnchecked(buf[pos:], d.MUID)
	return buf, nil
}

// DecodeDir decodes a single Dir entry from b, returning the Dir and total bytes consumed.
func DecodeDir(b []byte) (Dir, int, error) {
	if len(b) < 2 {
		return Dir{}, 0, ErrMalformedFrame
	}
	inner := int(binary.LittleEndian.Uint16(b[0:2]))
	total := 2 + inner
	if inner < minDirBody || len(b) < total {
		return Dir{}, 0, ErrMalformedFrame
	}
	sub := b[2:total]
	var d Dir
	d.Type = binary.LittleEndian.Uint16(sub[0:2])
	d.Dev = binary.LittleEndian.Uint32(sub[2:6])
	q, rest, err := getQid(sub[6:])
	if err != nil {
		return Dir{}, 0, err
	}
	d.Qid = q
	d.Mode = binary.LittleEndian.Uint32(rest[0:4])
	d.Atime = binary.LittleEndian.Uint32(rest[4:8])
	d.Mtime = binary.LittleEndian.Uint32(rest[8:12])
	d.Length = binary.LittleEndian.Uint64(rest[12:20])
	rest = rest[20:]

	if d.Name, rest, err = getStr(rest); err != nil {
		return Dir{}, 0, err
	}
	if d.UID, rest, err = getStr(rest); err != nil {
		return Dir{}, 0, err
	}
	if d.GID, rest, err = getStr(rest); err != nil {
		return Dir{}, 0, err
	}
	if d.MUID, rest, err = getStr(rest); err != nil {
		return Dir{}, 0, err
	}
	if len(rest) != 0 {
		return Dir{}, 0, ErrMalformedFrame
	}
	return d, total, nil
}

// DecodeDirs unpacks concatenated Dir entries from a directory Rread payload.
func DecodeDirs(b []byte) ([]Dir, error) {
	var dirs []Dir
	for len(b) > 0 {
		d, n, err := DecodeDir(b)
		if err != nil {
			return nil, err
		}
		dirs = append(dirs, d)
		b = b[n:]
	}
	return dirs, nil
}

// Message is implemented by all 9P2000 request and response payloads.
type Message interface {
	MsgType() uint8
	encodeBody(dst []byte) ([]byte, error)
}

type Tversion struct {
	MSize   uint32
	Version string
}

func (*Tversion) MsgType() uint8 { return TypeTversion }
func (m *Tversion) encodeBody(dst []byte) ([]byte, error) {
	dst = binary.LittleEndian.AppendUint32(dst, m.MSize)
	return appendStr(dst, m.Version)
}

type Rversion struct {
	MSize   uint32
	Version string
}

func (*Rversion) MsgType() uint8 { return TypeRversion }
func (m *Rversion) encodeBody(dst []byte) ([]byte, error) {
	dst = binary.LittleEndian.AppendUint32(dst, m.MSize)
	return appendStr(dst, m.Version)
}

type Tauth struct {
	Afid  uint32
	Uname string
	Aname string
}

func (*Tauth) MsgType() uint8 { return TypeTauth }
func (m *Tauth) encodeBody(dst []byte) ([]byte, error) {
	dst = binary.LittleEndian.AppendUint32(dst, m.Afid)
	var err error
	if dst, err = appendStr(dst, m.Uname); err != nil {
		return nil, err
	}
	return appendStr(dst, m.Aname)
}

type Rauth struct {
	Aqid Qid
}

func (*Rauth) MsgType() uint8 { return TypeRauth }
func (m *Rauth) encodeBody(dst []byte) ([]byte, error) {
	return appendQid(dst, m.Aqid), nil
}

type Tattach struct {
	Fid   uint32
	Afid  uint32
	Uname string
	Aname string
}

func (*Tattach) MsgType() uint8 { return TypeTattach }
func (m *Tattach) encodeBody(dst []byte) ([]byte, error) {
	dst = binary.LittleEndian.AppendUint32(dst, m.Fid)
	dst = binary.LittleEndian.AppendUint32(dst, m.Afid)
	var err error
	if dst, err = appendStr(dst, m.Uname); err != nil {
		return nil, err
	}
	return appendStr(dst, m.Aname)
}

type Rattach struct {
	Qid Qid
}

func (*Rattach) MsgType() uint8 { return TypeRattach }
func (m *Rattach) encodeBody(dst []byte) ([]byte, error) {
	return appendQid(dst, m.Qid), nil
}

type Rerror struct {
	Ename string
}

func (*Rerror) MsgType() uint8                          { return TypeRerror }
func (m *Rerror) encodeBody(dst []byte) ([]byte, error) { return appendStr(dst, m.Ename) }

type Tflush struct {
	Oldtag uint16
}

func (*Tflush) MsgType() uint8 { return TypeTflush }
func (m *Tflush) encodeBody(dst []byte) ([]byte, error) {
	return binary.LittleEndian.AppendUint16(dst, m.Oldtag), nil
}

type Rflush struct{}

func (*Rflush) MsgType() uint8                        { return TypeRflush }
func (*Rflush) encodeBody(dst []byte) ([]byte, error) { return dst, nil }

type Twalk struct {
	Fid    uint32
	Newfid uint32
	Wnames []string
}

func (*Twalk) MsgType() uint8 { return TypeTwalk }
func (m *Twalk) encodeBody(dst []byte) ([]byte, error) {
	if len(m.Wnames) > MaxWelem {
		return nil, fmt.Errorf("p9: Twalk has %d elements (max %d)", len(m.Wnames), MaxWelem)
	}
	dst = binary.LittleEndian.AppendUint32(dst, m.Fid)
	dst = binary.LittleEndian.AppendUint32(dst, m.Newfid)
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(m.Wnames)))
	var err error
	for _, w := range m.Wnames {
		if dst, err = appendStr(dst, w); err != nil {
			return nil, err
		}
	}
	return dst, nil
}

type Rwalk struct {
	Wqids []Qid
}

func (*Rwalk) MsgType() uint8 { return TypeRwalk }
func (m *Rwalk) encodeBody(dst []byte) ([]byte, error) {
	if len(m.Wqids) > MaxWelem {
		return nil, fmt.Errorf("p9: Rwalk has %d qids (max %d)", len(m.Wqids), MaxWelem)
	}
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(m.Wqids)))
	for _, q := range m.Wqids {
		dst = appendQid(dst, q)
	}
	return dst, nil
}

type Topen struct {
	Fid  uint32
	Mode uint8
}

func (*Topen) MsgType() uint8 { return TypeTopen }
func (m *Topen) encodeBody(dst []byte) ([]byte, error) {
	dst = binary.LittleEndian.AppendUint32(dst, m.Fid)
	return append(dst, m.Mode), nil
}

type Ropen struct {
	Qid    Qid
	IOUnit uint32
}

func (*Ropen) MsgType() uint8 { return TypeRopen }
func (m *Ropen) encodeBody(dst []byte) ([]byte, error) {
	dst = appendQid(dst, m.Qid)
	return binary.LittleEndian.AppendUint32(dst, m.IOUnit), nil
}

type Tcreate struct {
	Fid  uint32
	Name string
	Perm uint32
	Mode uint8
}

func (*Tcreate) MsgType() uint8 { return TypeTcreate }
func (m *Tcreate) encodeBody(dst []byte) ([]byte, error) {
	dst = binary.LittleEndian.AppendUint32(dst, m.Fid)
	var err error
	if dst, err = appendStr(dst, m.Name); err != nil {
		return nil, err
	}
	dst = binary.LittleEndian.AppendUint32(dst, m.Perm)
	return append(dst, m.Mode), nil
}

type Rcreate struct {
	Qid    Qid
	IOUnit uint32
}

func (*Rcreate) MsgType() uint8 { return TypeRcreate }
func (m *Rcreate) encodeBody(dst []byte) ([]byte, error) {
	dst = appendQid(dst, m.Qid)
	return binary.LittleEndian.AppendUint32(dst, m.IOUnit), nil
}

type Tread struct {
	Fid    uint32
	Offset uint64
	Count  uint32
}

func (*Tread) MsgType() uint8 { return TypeTread }
func (m *Tread) encodeBody(dst []byte) ([]byte, error) {
	dst = binary.LittleEndian.AppendUint32(dst, m.Fid)
	dst = binary.LittleEndian.AppendUint64(dst, m.Offset)
	return binary.LittleEndian.AppendUint32(dst, m.Count), nil
}

type Rread struct {
	Data []byte
}

func (*Rread) MsgType() uint8 { return TypeRread }
func (m *Rread) encodeBody(dst []byte) ([]byte, error) {
	dst = binary.LittleEndian.AppendUint32(dst, uint32(len(m.Data)))
	return append(dst, m.Data...), nil
}

type Twrite struct {
	Fid    uint32
	Offset uint64
	Data   []byte
}

func (*Twrite) MsgType() uint8 { return TypeTwrite }
func (m *Twrite) encodeBody(dst []byte) ([]byte, error) {
	dst = binary.LittleEndian.AppendUint32(dst, m.Fid)
	dst = binary.LittleEndian.AppendUint64(dst, m.Offset)
	dst = binary.LittleEndian.AppendUint32(dst, uint32(len(m.Data)))
	return append(dst, m.Data...), nil
}

type Rwrite struct {
	Count uint32
}

func (*Rwrite) MsgType() uint8 { return TypeRwrite }
func (m *Rwrite) encodeBody(dst []byte) ([]byte, error) {
	return binary.LittleEndian.AppendUint32(dst, m.Count), nil
}

type Tclunk struct {
	Fid uint32
}

func (*Tclunk) MsgType() uint8 { return TypeTclunk }
func (m *Tclunk) encodeBody(dst []byte) ([]byte, error) {
	return binary.LittleEndian.AppendUint32(dst, m.Fid), nil
}

type Rclunk struct{}

func (*Rclunk) MsgType() uint8                        { return TypeRclunk }
func (*Rclunk) encodeBody(dst []byte) ([]byte, error) { return dst, nil }

type Tremove struct {
	Fid uint32
}

func (*Tremove) MsgType() uint8 { return TypeTremove }
func (m *Tremove) encodeBody(dst []byte) ([]byte, error) {
	return binary.LittleEndian.AppendUint32(dst, m.Fid), nil
}

type Rremove struct{}

func (*Rremove) MsgType() uint8                        { return TypeRremove }
func (*Rremove) encodeBody(dst []byte) ([]byte, error) { return dst, nil }

type Tstat struct {
	Fid uint32
}

func (*Tstat) MsgType() uint8 { return TypeTstat }
func (m *Tstat) encodeBody(dst []byte) ([]byte, error) {
	return binary.LittleEndian.AppendUint32(dst, m.Fid), nil
}

type Rstat struct {
	Stat Dir
}

func (*Rstat) MsgType() uint8 { return TypeRstat }
func (m *Rstat) encodeBody(dst []byte) ([]byte, error) {
	raw, err := m.Stat.MarshalBinary()
	if err != nil {
		return nil, err
	}
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(raw)))
	return append(dst, raw...), nil
}

type Twstat struct {
	Fid  uint32
	Stat Dir
}

func (*Twstat) MsgType() uint8 { return TypeTwstat }
func (m *Twstat) encodeBody(dst []byte) ([]byte, error) {
	raw, err := m.Stat.MarshalBinary()
	if err != nil {
		return nil, err
	}
	dst = binary.LittleEndian.AppendUint32(dst, m.Fid)
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(raw)))
	return append(dst, raw...), nil
}

type Rwstat struct{}

func (*Rwstat) MsgType() uint8                        { return TypeRwstat }
func (*Rwstat) encodeBody(dst []byte) ([]byte, error) { return dst, nil }

// EncodeFrame serializes msg into a complete 9P2000 wire frame enforcing msize.
func EncodeFrame(msize uint32, tag uint16, msg Message) ([]byte, error) {
	if msize < MinMSize {
		msize = MinMSize
	}
	if msize > MaxMSize {
		msize = MaxMSize
	}
	hint := HeaderSize + 64
	switch m := msg.(type) {
	case *Rread:
		hint = HeaderSize + 4 + len(m.Data)
	case *Twrite:
		hint = HeaderSize + 16 + len(m.Data)
	}
	buf := make([]byte, HeaderSize, hint)
	buf[4] = msg.MsgType()
	binary.LittleEndian.PutUint16(buf[5:7], tag)

	var err error
	buf, err = msg.encodeBody(buf)
	if err != nil {
		return nil, err
	}
	if uint64(len(buf)) > uint64(msize) {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(buf), msize)
	}
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(buf)))
	return buf, nil
}

// WriteFrame encodes and writes a single 9P2000 frame to w.
func WriteFrame(w io.Writer, msize uint32, tag uint16, msg Message) error {
	frame, err := EncodeFrame(msize, tag, msg)
	if err != nil {
		return err
	}
	_, err = w.Write(frame)
	return err
}

// ReadFrame reads and decodes a single 9P2000 frame from r enforcing msize.
func ReadFrame(r io.Reader, msize uint32) (uint16, Message, error) {
	if msize < MinMSize {
		msize = MinMSize
	}
	if msize > MaxMSize {
		msize = MaxMSize
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	size := binary.LittleEndian.Uint32(lenBuf[:])
	if size < HeaderSize {
		return 0, nil, fmt.Errorf("%w: frame size %d < %d", ErrMalformedFrame, size, HeaderSize)
	}
	if size > msize {
		return 0, nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, size, msize)
	}
	frame := make([]byte, int(size))
	copy(frame[0:4], lenBuf[:])
	if _, err := io.ReadFull(r, frame[4:]); err != nil {
		if errors.Is(err, io.EOF) {
			return 0, nil, io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return DecodeFrame(frame)
}

// DecodeFrame parses a complete 9P2000 wire frame (including its 4-byte size prefix).
func DecodeFrame(frame []byte) (uint16, Message, error) {
	if len(frame) < HeaderSize {
		return 0, nil, ErrMalformedFrame
	}
	size := binary.LittleEndian.Uint32(frame[0:4])
	if uint64(size) != uint64(len(frame)) {
		return 0, nil, ErrMalformedFrame
	}
	mtype := frame[4]
	tag := binary.LittleEndian.Uint16(frame[5:7])
	b := frame[7:]

	switch mtype {
	case TypeTversion:
		ms, s, rest, err := getU32Str(b)
		if err != nil || len(rest) != 0 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Tversion{MSize: ms, Version: s}, nil
	case TypeRversion:
		ms, s, rest, err := getU32Str(b)
		if err != nil || len(rest) != 0 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Rversion{MSize: ms, Version: s}, nil
	case TypeTauth:
		afid, rest, err := getU32(b)
		if err != nil {
			return 0, nil, err
		}
		uname, rest, err := getStr(rest)
		if err != nil {
			return 0, nil, err
		}
		aname, rest, err := getStr(rest)
		if err != nil || len(rest) != 0 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Tauth{Afid: afid, Uname: uname, Aname: aname}, nil
	case TypeRauth:
		q, rest, err := getQid(b)
		if err != nil || len(rest) != 0 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Rauth{Aqid: q}, nil
	case TypeTattach:
		fid, rest, err := getU32(b)
		if err != nil {
			return 0, nil, err
		}
		afid, rest, err := getU32(rest)
		if err != nil {
			return 0, nil, err
		}
		uname, rest, err := getStr(rest)
		if err != nil {
			return 0, nil, err
		}
		aname, rest, err := getStr(rest)
		if err != nil || len(rest) != 0 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Tattach{Fid: fid, Afid: afid, Uname: uname, Aname: aname}, nil
	case TypeRattach:
		q, rest, err := getQid(b)
		if err != nil || len(rest) != 0 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Rattach{Qid: q}, nil
	case TypeRerror:
		ename, rest, err := getStr(b)
		if err != nil || len(rest) != 0 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Rerror{Ename: ename}, nil
	case TypeTflush:
		if len(b) != 2 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Tflush{Oldtag: binary.LittleEndian.Uint16(b)}, nil
	case TypeRflush:
		if len(b) != 0 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Rflush{}, nil
	case TypeTwalk:
		if len(b) < 10 {
			return 0, nil, ErrMalformedFrame
		}
		fid := binary.LittleEndian.Uint32(b[0:4])
		newfid := binary.LittleEndian.Uint32(b[4:8])
		nw := int(binary.LittleEndian.Uint16(b[8:10]))
		if nw > MaxWelem {
			return 0, nil, ErrMalformedFrame
		}
		rest := b[10:]
		var wnames []string
		if nw > 0 {
			wnames = make([]string, nw)
			var err error
			for i := 0; i < nw; i++ {
				if wnames[i], rest, err = getStr(rest); err != nil {
					return 0, nil, err
				}
			}
		}
		if len(rest) != 0 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Twalk{Fid: fid, Newfid: newfid, Wnames: wnames}, nil
	case TypeRwalk:
		if len(b) < 2 {
			return 0, nil, ErrMalformedFrame
		}
		nq := int(binary.LittleEndian.Uint16(b[0:2]))
		if nq > MaxWelem || len(b) != 2+nq*QidSize {
			return 0, nil, ErrMalformedFrame
		}
		rest := b[2:]
		var wqids []Qid
		if nq > 0 {
			wqids = make([]Qid, nq)
			for i := 0; i < nq; i++ {
				wqids[i], rest, _ = getQid(rest)
			}
		}
		return tag, &Rwalk{Wqids: wqids}, nil
	case TypeTopen:
		if len(b) != 5 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Topen{Fid: binary.LittleEndian.Uint32(b[0:4]), Mode: b[4]}, nil
	case TypeRopen:
		q, rest, err := getQid(b)
		if err != nil || len(rest) != 4 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Ropen{Qid: q, IOUnit: binary.LittleEndian.Uint32(rest)}, nil
	case TypeTcreate:
		fid, name, rest, err := getU32Str(b)
		if err != nil || len(rest) != 5 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Tcreate{
			Fid:  fid,
			Name: name,
			Perm: binary.LittleEndian.Uint32(rest[0:4]),
			Mode: rest[4],
		}, nil
	case TypeRcreate:
		q, rest, err := getQid(b)
		if err != nil || len(rest) != 4 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Rcreate{Qid: q, IOUnit: binary.LittleEndian.Uint32(rest)}, nil
	case TypeTread:
		if len(b) != 16 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Tread{
			Fid:    binary.LittleEndian.Uint32(b[0:4]),
			Offset: binary.LittleEndian.Uint64(b[4:12]),
			Count:  binary.LittleEndian.Uint32(b[12:16]),
		}, nil
	case TypeRread:
		if len(b) < 4 {
			return 0, nil, ErrMalformedFrame
		}
		cnt := binary.LittleEndian.Uint32(b[0:4])
		if uint64(cnt) != uint64(len(b)-4) {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Rread{Data: b[4:]}, nil
	case TypeTwrite:
		if len(b) < 16 {
			return 0, nil, ErrMalformedFrame
		}
		fid := binary.LittleEndian.Uint32(b[0:4])
		off := binary.LittleEndian.Uint64(b[4:12])
		cnt := binary.LittleEndian.Uint32(b[12:16])
		if uint64(cnt) != uint64(len(b)-16) {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Twrite{Fid: fid, Offset: off, Data: b[16:]}, nil
	case TypeRwrite:
		if len(b) != 4 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Rwrite{Count: binary.LittleEndian.Uint32(b)}, nil
	case TypeTclunk:
		if len(b) != 4 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Tclunk{Fid: binary.LittleEndian.Uint32(b)}, nil
	case TypeRclunk:
		if len(b) != 0 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Rclunk{}, nil
	case TypeTremove:
		if len(b) != 4 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Tremove{Fid: binary.LittleEndian.Uint32(b)}, nil
	case TypeRremove:
		if len(b) != 0 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Rremove{}, nil
	case TypeTstat:
		if len(b) != 4 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Tstat{Fid: binary.LittleEndian.Uint32(b)}, nil
	case TypeRstat:
		if len(b) < 2 {
			return 0, nil, ErrMalformedFrame
		}
		n := int(binary.LittleEndian.Uint16(b[0:2]))
		if len(b)-2 != n {
			return 0, nil, ErrMalformedFrame
		}
		d, used, err := DecodeDir(b[2:])
		if err != nil || used != n {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Rstat{Stat: d}, nil
	case TypeTwstat:
		if len(b) < 6 {
			return 0, nil, ErrMalformedFrame
		}
		fid := binary.LittleEndian.Uint32(b[0:4])
		n := int(binary.LittleEndian.Uint16(b[4:6]))
		if len(b)-6 != n {
			return 0, nil, ErrMalformedFrame
		}
		d, used, err := DecodeDir(b[6:])
		if err != nil || used != n {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Twstat{Fid: fid, Stat: d}, nil
	case TypeRwstat:
		if len(b) != 0 {
			return 0, nil, ErrMalformedFrame
		}
		return tag, &Rwstat{}, nil
	default:
		return 0, nil, fmt.Errorf("%w: unknown message type %d", ErrMalformedFrame, mtype)
	}
}

func appendQid(dst []byte, q Qid) []byte {
	var b [QidSize]byte
	putQid(b[:], q)
	return append(dst, b[:]...)
}

func appendStr(dst []byte, s string) ([]byte, error) {
	if len(s) > 0xFFFF {
		return nil, fmt.Errorf("p9: string exceeds uint16 max (%d bytes)", len(s))
	}
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(s)))
	return append(dst, s...), nil
}

func putStrUnchecked(dst []byte, s string) int {
	binary.LittleEndian.PutUint16(dst[0:2], uint16(len(s)))
	copy(dst[2:], s)
	return 2 + len(s)
}

func getU32(b []byte) (uint32, []byte, error) {
	if len(b) < 4 {
		return 0, nil, ErrMalformedFrame
	}
	return binary.LittleEndian.Uint32(b[0:4]), b[4:], nil
}

func getStr(b []byte) (string, []byte, error) {
	if len(b) < 2 {
		return "", nil, ErrMalformedFrame
	}
	n := int(binary.LittleEndian.Uint16(b[0:2]))
	if len(b)-2 < n {
		return "", nil, ErrMalformedFrame
	}
	return string(b[2 : 2+n]), b[2+n:], nil
}

func getU32Str(b []byte) (uint32, string, []byte, error) {
	v, rest, err := getU32(b)
	if err != nil {
		return 0, "", nil, err
	}
	s, rest, err := getStr(rest)
	if err != nil {
		return 0, "", nil, err
	}
	return v, s, rest, nil
}
