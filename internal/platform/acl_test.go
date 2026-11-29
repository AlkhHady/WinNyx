package platform

import (
	"encoding/binary"
	"testing"
)

func buildTestSID(auth uint64, subs ...uint32) []byte {
	b := make([]byte, 8+4*len(subs))
	b[0] = 1
	b[1] = byte(len(subs))
	for i := 5; i >= 0; i-- {
		b[2+i] = byte(auth & 0xff)
		auth >>= 8
	}
	for i, sub := range subs {
		binary.LittleEndian.PutUint32(b[8+i*4:12+i*4], sub)
	}
	return b
}

func buildStdACE(aceType, flags uint8, mask uint32, sid []byte) []byte {
	size := 8 + len(sid)
	b := make([]byte, size)
	b[0] = aceType
	b[1] = flags
	binary.LittleEndian.PutUint16(b[2:4], uint16(size))
	binary.LittleEndian.PutUint32(b[4:8], mask)
	copy(b[8:], sid)
	return b
}

func buildTestSD(ownerSID []byte, aces ...[]byte) []byte {
	var aclBody []byte
	for _, a := range aces {
		aclBody = append(aclBody, a...)
	}
	acl := make([]byte, 8+len(aclBody))
	acl[0] = 2
	binary.LittleEndian.PutUint16(acl[2:4], uint16(len(acl)))
	binary.LittleEndian.PutUint16(acl[4:6], uint16(len(aces)))
	copy(acl[8:], aclBody)

	offOwner := uint32(20)
	offDacl := offOwner + uint32(len(ownerSID))

	sd := make([]byte, int(offDacl)+len(acl))
	sd[0] = 1
	binary.LittleEndian.PutUint16(sd[2:4], seDaclPresent|0x8000)
	binary.LittleEndian.PutUint32(sd[4:8], offOwner)
	binary.LittleEndian.PutUint32(sd[16:20], offDacl)
	copy(sd[offOwner:], ownerSID)
	copy(sd[offDacl:], acl)
	return sd
}

func TestParseSecurityDescriptorAndEvaluateAccess(t *testing.T) {
	systemSID := buildTestSID(5, 18)
	usersSID := buildTestSID(5, 32, 545)
	aliceSID := buildTestSID(5, 21, 1000, 1001)

	sdBytes := buildTestSD(
		systemSID,
		buildStdACE(aceTypeAccessDenied, 0, GenericWrite, aliceSID),
		buildStdACE(aceTypeAccessAllowed, inheritOnlyACE, GenericAll, usersSID),
		buildStdACE(aceTypeAccessAllowed, 0, GenericWrite, usersSID),
	)

	sd, err := ParseSecurityDescriptor(sdBytes)
	if err != nil {
		t.Fatalf("ParseSecurityDescriptor failed: %v", err)
	}
	if sd.OwnerSID != "S-1-5-18" {
		t.Fatalf("unexpected owner SID: %s", sd.OwnerSID)
	}

	// Alice belongs to Users, so DENY for Alice blocks GenericWrite despite Users ALLOW.
	aliceTokens := map[string]struct{}{
		"S-1-5-21-1000-1001": {},
		"S-1-5-32-545":       {},
	}
	resAlice := EvaluateWriteAccess(sd, aliceTokens, RightFileWrite|RightWriteDAC, FileGenericMapping)
	if resAlice.Writable {
		t.Fatalf("expected explicit DENY ACE to block write access for Alice, got %+v", resAlice)
	}

	// Bob belongs to Users only -> should get WriteData from GenericWrite (ignoring INHERIT_ONLY GenericAll).
	bobTokens := map[string]struct{}{
		"S-1-5-21-1000-1002": {},
		"S-1-5-32-545":       {},
	}
	resBob := EvaluateWriteAccess(sd, bobTokens, RightFileWrite|RightWriteDAC, FileGenericMapping)
	if !resBob.Writable {
		t.Fatalf("expected Users ALLOW ACE to grant write access for Bob")
	}
	for _, r := range resBob.MatchedRights {
		if r == "WriteDAC" {
			t.Fatalf("INHERIT_ONLY GenericAll ACE should not grant WriteDAC on object itself")
		}
	}
}

func TestParseObjectACEWithGUID(t *testing.T) {
	domUserSID := buildTestSID(5, 21, 500, 513)
	guid := []byte{0xaa, 0xf6, 0x31, 0x11, 0x07, 0x9c, 0xd1, 0x11, 0xf7, 0x9f, 0x00, 0xc0, 0x4f, 0xc2, 0xdc, 0xd2}

	aceSize := 12 + 16 + len(domUserSID)
	ace := make([]byte, aceSize)
	ace[0] = aceTypeAccessAllowedObject
	binary.LittleEndian.PutUint16(ace[2:4], uint16(aceSize))
	binary.LittleEndian.PutUint32(ace[4:8], 0x00000100)
	binary.LittleEndian.PutUint32(ace[8:12], aceObjectTypePresent)
	copy(ace[12:28], guid)
	copy(ace[28:], domUserSID)

	sd, err := ParseSecurityDescriptor(buildTestSD(domUserSID, ace))
	if err != nil {
		t.Fatalf("ParseSecurityDescriptor failed: %v", err)
	}
	if len(sd.DACL) != 1 || sd.DACL[0].ObjectTypeGUID != "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" {
		t.Fatalf("unexpected parsed object ACE: %+v", sd.DACL)
	}
	if sd.DACL[0].SID != "S-1-5-21-500-513" {
		t.Fatalf("unexpected SID in object ACE: %s", sd.DACL[0].SID)
	}
	access := EvaluateWriteAccess(sd, map[string]struct{}{"S-1-5-21-500-513": {}}, 0x100, GenericMapping{})
	if !access.Writable {
		t.Fatalf("object ACE should grant extended right, got %+v", access)
	}
}

func TestNullDACLAllowsBroadWriteAccess(t *testing.T) {
	data := make([]byte, 20)
	data[0] = 1
	binary.LittleEndian.PutUint16(data[2:4], seDaclPresent|0x8000)
	sd, err := ParseSecurityDescriptor(data)
	if err != nil {
		t.Fatalf("ParseSecurityDescriptor failed: %v", err)
	}
	if !sd.DACLNull {
		t.Fatal("expected descriptor with a present, null DACL")
	}
	access := EvaluateWriteAccess(sd, map[string]struct{}{"S-1-1-0": {}}, RightWriteDAC, GenericMapping{})
	if !access.Writable || len(access.MatchedSIDs) != 1 {
		t.Fatalf("null DACL should allow broad write access, got %+v", access)
	}
}
