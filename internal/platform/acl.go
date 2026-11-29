package platform

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/AlkhHady/WinNyx/internal/model"
)

const (
	seDaclPresent  = 0x0004
	inheritOnlyACE = 0x08

	aceTypeAccessAllowed       = 0x00
	aceTypeAccessDenied        = 0x01
	aceTypeAccessAllowedObject = 0x05
	aceTypeAccessDeniedObject  = 0x06

	aceObjectTypePresent          = 0x01
	aceInheritedObjectTypePresent = 0x02

	GenericRead    = uint32(0x80000000)
	GenericWrite   = uint32(0x40000000)
	GenericExecute = uint32(0x20000000)
	GenericAll     = uint32(0x10000000)

	RightWriteDAC  = uint32(0x00040000)
	RightWriteOwn  = uint32(0x00080000)
	RightDelete    = uint32(0x00010000)
	RightFileWrite = uint32(0x00000002)
	RightFileApp   = uint32(0x00000004)
	RightSvcChange = uint32(0x00000002)
	RightKeySet    = uint32(0x00000002)
	RightKeySubkey = uint32(0x00000004)
)

type GenericMapping struct {
	Read    uint32
	Write   uint32
	Execute uint32
	All     uint32
}

var (
	FileGenericMapping = GenericMapping{
		Read:    0x00120089,
		Write:   0x00120116,
		Execute: 0x001200A0,
		All:     0x001F01FF,
	}
	ServiceGenericMapping = GenericMapping{
		Read:    0x0002008D,
		Write:   0x00020002,
		Execute: 0x00020010,
		All:     0x000F01FF,
	}
	RegistryGenericMapping = GenericMapping{
		Read:    0x00020019,
		Write:   0x00020006,
		Execute: 0x00020019,
		All:     0x000F003F,
	}
)

type ACE struct {
	Type                uint8
	Flags               uint8
	Mask                uint32
	SID                 string
	ObjectTypeGUID      string
	InheritedObjectGUID string
}

type SecurityDescriptor struct {
	Revision    uint8
	Control     uint16
	OwnerSID    string
	GroupSID    string
	DACLPresent bool
	DACLNull    bool
	DACL        []ACE
}

func ParseSecurityDescriptor(raw []byte) (*SecurityDescriptor, error) {
	if len(raw) < 20 {
		return nil, errors.New("security descriptor shorter than 20 bytes")
	}
	rev := raw[0]
	if rev != 1 {
		return nil, fmt.Errorf("unsupported security descriptor revision %d", rev)
	}

	sd := &SecurityDescriptor{
		Revision:    rev,
		Control:     binary.LittleEndian.Uint16(raw[2:4]),
		DACLPresent: binary.LittleEndian.Uint16(raw[2:4])&seDaclPresent != 0,
	}

	offOwner := binary.LittleEndian.Uint32(raw[4:8])
	offGroup := binary.LittleEndian.Uint32(raw[8:12])
	offDacl := binary.LittleEndian.Uint32(raw[16:20])

	if offOwner != 0 {
		sid, _, err := ParseSID(raw, int(offOwner))
		if err != nil {
			return nil, fmt.Errorf("owner SID: %w", err)
		}
		sd.OwnerSID = sid
	}
	if offGroup != 0 {
		sid, _, err := ParseSID(raw, int(offGroup))
		if err != nil {
			return nil, fmt.Errorf("group SID: %w", err)
		}
		sd.GroupSID = sid
	}
	if sd.DACLPresent && offDacl != 0 {
		aces, err := parseACL(raw, int(offDacl))
		if err != nil {
			return nil, fmt.Errorf("dacl: %w", err)
		}
		sd.DACL = aces
	}
	if sd.DACLPresent && offDacl == 0 {
		sd.DACLNull = true
	}

	return sd, nil
}

func ParseSID(raw []byte, offset int) (string, int, error) {
	if offset < 0 || offset+8 > len(raw) {
		return "", 0, errors.New("SID out of bounds")
	}
	rev := raw[offset]
	subCount := int(raw[offset+1])
	size := 8 + subCount*4
	if offset+size > len(raw) {
		return "", 0, errors.New("SID subauthorities out of bounds")
	}

	var auth uint64
	for i := 0; i < 6; i++ {
		auth = (auth << 8) | uint64(raw[offset+2+i])
	}

	var b strings.Builder
	fmt.Fprintf(&b, "S-%d-%d", rev, auth)
	for i := 0; i < subCount; i++ {
		sub := binary.LittleEndian.Uint32(raw[offset+8+i*4 : offset+12+i*4])
		fmt.Fprintf(&b, "-%d", sub)
	}
	return b.String(), size, nil
}

func parseACL(raw []byte, offset int) ([]ACE, error) {
	if offset < 0 || offset+8 > len(raw) {
		return nil, errors.New("ACL header out of bounds")
	}
	aclSize := int(binary.LittleEndian.Uint16(raw[offset+2 : offset+4]))
	aceCount := int(binary.LittleEndian.Uint16(raw[offset+4 : offset+6]))
	if offset+aclSize > len(raw) || aclSize < 8 {
		return nil, errors.New("ACL size out of bounds")
	}

	aces := make([]ACE, 0, aceCount)
	cursor := offset + 8
	end := offset + aclSize

	for i := 0; i < aceCount && cursor+4 <= end; i++ {
		aceType := raw[cursor]
		aceFlags := raw[cursor+1]
		aceSize := int(binary.LittleEndian.Uint16(raw[cursor+2 : cursor+4]))
		if aceSize < 4 || cursor+aceSize > end {
			return nil, errors.New("ACE size out of bounds")
		}

		ace := ACE{Type: aceType, Flags: aceFlags}
		switch aceType {
		case aceTypeAccessAllowed, aceTypeAccessDenied:
			if aceSize < 16 {
				return nil, errors.New("standard ACE truncated")
			}
			ace.Mask = binary.LittleEndian.Uint32(raw[cursor+4 : cursor+8])
			sid, _, err := ParseSID(raw[:cursor+aceSize], cursor+8)
			if err != nil {
				return nil, err
			}
			ace.SID = sid
			aces = append(aces, ace)
		case aceTypeAccessAllowedObject, aceTypeAccessDeniedObject:
			if aceSize < 12 {
				return nil, errors.New("object ACE truncated")
			}
			ace.Mask = binary.LittleEndian.Uint32(raw[cursor+4 : cursor+8])
			objFlags := binary.LittleEndian.Uint32(raw[cursor+8 : cursor+12])
			pos := cursor + 12
			if objFlags&aceObjectTypePresent != 0 {
				if pos+16 > cursor+aceSize {
					return nil, errors.New("object ACE type GUID out of bounds")
				}
				ace.ObjectTypeGUID = formatWinGUID(raw[pos : pos+16])
				pos += 16
			}
			if objFlags&aceInheritedObjectTypePresent != 0 {
				if pos+16 > cursor+aceSize {
					return nil, errors.New("object ACE inherited GUID out of bounds")
				}
				ace.InheritedObjectGUID = formatWinGUID(raw[pos : pos+16])
				pos += 16
			}
			sid, _, err := ParseSID(raw[:cursor+aceSize], pos)
			if err != nil {
				return nil, err
			}
			ace.SID = sid
			aces = append(aces, ace)
		}

		cursor += aceSize
	}

	return aces, nil
}

func formatWinGUID(b []byte) string {
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

func (m GenericMapping) Map(mask uint32) uint32 {
	out := mask & 0x00FFFFFF
	if mask&GenericRead != 0 {
		out |= m.Read
	}
	if mask&GenericWrite != 0 {
		out |= m.Write
	}
	if mask&GenericExecute != 0 {
		out |= m.Execute
	}
	if mask&GenericAll != 0 {
		out |= m.All
	}
	return out
}

// EvaluateWriteAccess checks whether any enabled SID in tokenSIDs is granted
// any bit in writeMask (respecting explicit DENY ACEs and INHERIT_ONLY flags).
func EvaluateWriteAccess(sd *SecurityDescriptor, tokenSIDs map[string]struct{}, writeMask uint32, mapping GenericMapping) model.AccessAssessment {
	return evaluateWriteAccess(sd, tokenSIDs, writeMask, mapping, nil)
}

func EvaluateWriteAccessNamed(sd *SecurityDescriptor, tokenSIDs map[string]struct{}, writeMask uint32, mapping GenericMapping, rightNames map[uint32]string) model.AccessAssessment {
	return evaluateWriteAccess(sd, tokenSIDs, writeMask, mapping, rightNames)
}

func evaluateWriteAccess(sd *SecurityDescriptor, tokenSIDs map[string]struct{}, writeMask uint32, mapping GenericMapping, rightNames map[uint32]string) model.AccessAssessment {
	if sd == nil {
		return model.AccessAssessment{}
	}
	res := model.AccessAssessment{Evaluated: true}
	if !sd.DACLPresent || sd.DACLNull {
		res.Writable = true
		for sid := range tokenSIDs {
			res.MatchedSIDs = append(res.MatchedSIDs, FriendlySIDName(sid))
		}
		sort.Strings(res.MatchedSIDs)
		if len(rightNames) == 0 {
			res.MatchedRights = describeWriteRights(writeMask, mapping)
		} else {
			for bit, name := range rightNames {
				if writeMask&bit != 0 {
					res.MatchedRights = append(res.MatchedRights, name)
				}
			}
			sort.Strings(res.MatchedRights)
		}
		return res
	}

	var denied uint32
	var granted uint32
	matchedSIDs := make(map[string]struct{})

	for _, ace := range sd.DACL {
		if ace.Flags&inheritOnlyACE != 0 {
			continue
		}
		if _, member := tokenSIDs[ace.SID]; !member {
			continue
		}
		effMask := mapping.Map(ace.Mask)
		switch ace.Type {
		case aceTypeAccessDenied, aceTypeAccessDeniedObject:
			denied |= effMask
		case aceTypeAccessAllowed, aceTypeAccessAllowedObject:
			allowed := effMask &^ denied
			if allowed&writeMask != 0 {
				granted |= allowed & writeMask
				matchedSIDs[FriendlySIDName(ace.SID)] = struct{}{}
			}
		}
	}

	if granted != 0 {
		res.Writable = true
		for s := range matchedSIDs {
			res.MatchedSIDs = append(res.MatchedSIDs, s)
		}
		sort.Strings(res.MatchedSIDs)
		if len(rightNames) == 0 {
			res.MatchedRights = describeWriteRights(granted, mapping)
		} else {
			for bit, name := range rightNames {
				if granted&bit != 0 {
					res.MatchedRights = append(res.MatchedRights, name)
				}
			}
			sort.Strings(res.MatchedRights)
		}
	}
	return res
}

func describeWriteRights(mask uint32, mapping GenericMapping) []string {
	var rights []string
	if mask&RightWriteDAC != 0 {
		rights = append(rights, "WriteDAC")
	}
	if mask&RightWriteOwn != 0 {
		rights = append(rights, "WriteOwner")
	}
	if mask&RightDelete != 0 {
		rights = append(rights, "Delete")
	}
	switch mapping {
	case ServiceGenericMapping:
		if mask&RightSvcChange != 0 {
			rights = append(rights, "ChangeConfig")
		}
	case RegistryGenericMapping:
		if mask&RightKeySet != 0 {
			rights = append(rights, "SetValue")
		}
		if mask&RightKeySubkey != 0 {
			rights = append(rights, "CreateSubKey")
		}
	default:
		if mask&RightFileWrite != 0 {
			rights = append(rights, "WriteData/AddFile")
		}
		if mask&RightFileApp != 0 {
			rights = append(rights, "AppendData/AddSubdir")
		}
	}
	return rights
}

func FriendlySIDName(sid string) string {
	switch sid {
	case "S-1-1-0":
		return "Everyone (" + sid + ")"
	case "S-1-5-7":
		return "Anonymous (" + sid + ")"
	case "S-1-5-11":
		return "Authenticated Users (" + sid + ")"
	case "S-1-5-18":
		return "SYSTEM (" + sid + ")"
	case "S-1-5-19":
		return "LOCAL SERVICE (" + sid + ")"
	case "S-1-5-20":
		return "NETWORK SERVICE (" + sid + ")"
	case "S-1-5-32-544":
		return "BUILTIN\\Administrators (" + sid + ")"
	case "S-1-5-32-545":
		return "BUILTIN\\Users (" + sid + ")"
	case "S-1-5-32-547":
		return "BUILTIN\\Power Users (" + sid + ")"
	default:
		return sid
	}
}
