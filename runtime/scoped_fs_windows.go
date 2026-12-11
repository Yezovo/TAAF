//go:build windows

package runtime

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	modNtdll                      = syscall.NewLazyDLL("ntdll.dll")
	procNtCreateFile              = modNtdll.NewProc("NtCreateFile")
	procNtSetInformationFile      = modNtdll.NewProc("NtSetInformationFile")
	modKernel32Scoped             = syscall.NewLazyDLL("kernel32.dll")
	procSetFileInformationByHandl = modKernel32Scoped.NewProc("SetFileInformationByHandle")
)

const (
	ntObjCaseInsensitive        = 0x00000040
	ntFileOpen                  = 1
	ntFileCreate                = 2
	ntFileDirectoryFile         = 0x00000001
	ntFileSynchronousIONonAlert = 0x00000020
	ntFileNonDirectoryFile      = 0x00000040
	ntFileOpenReparsePoint      = 0x00200000

	ntFileListDirectory   = 0x00000001
	ntFileAddFile         = 0x00000002
	ntFileAddSubdirectory = 0x00000004
	ntFileTraverse        = 0x00000020
	ntFileReadAttributes  = 0x00000080
	ntFileWriteAttributes = 0x00000100
	ntDelete              = 0x00010000
	ntSynchronize         = 0x00100000
	ntGenericRead         = 0x80000000
	ntGenericWrite        = 0x40000000

	ntFileShareAll = syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE

	ntStatusObjectNameNotFound  = 0xC0000034
	ntStatusObjectNameCollision = 0xC0000035

	ntFileRenameInformation = 10
	winFileDispositionInfo  = 4

	winFileFlagOpenReparsePoint = 0x00200000
)

type ntUnicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        *uint16
}

type ntObjectAttributes struct {
	Length                   uint32
	RootDirectory            syscall.Handle
	ObjectName               *ntUnicodeString
	Attributes               uint32
	SecurityDescriptor       uintptr
	SecurityQualityOfService uintptr
}

type ntIOStatusBlock struct {
	Status      uintptr
	Information uintptr
}

func ntCreateFileRelative(rootDir syscall.Handle, name string, desiredAccess uint32, fileAttrs uint32, createDisposition uint32, createOptions uint32) (syscall.Handle, uint32, error) {
	u16, err := syscall.UTF16FromString(name)
	if err != nil {
		return syscall.InvalidHandle, 0, err
	}
	// Exclude trailing NUL in UNICODE_STRING.Length.
	byteLen := uint16((len(u16) - 1) * 2)
	us := ntUnicodeString{
		Length:        byteLen,
		MaximumLength: uint16(len(u16) * 2),
		Buffer:        &u16[0],
	}
	oa := ntObjectAttributes{
		Length:        uint32(unsafe.Sizeof(ntObjectAttributes{})),
		RootDirectory: rootDir,
		ObjectName:    &us,
		Attributes:    ntObjCaseInsensitive,
	}
	var iosb ntIOStatusBlock
	var handle syscall.Handle
	r1, _, _ := procNtCreateFile.Call(
		uintptr(unsafe.Pointer(&handle)),
		uintptr(desiredAccess),
		uintptr(unsafe.Pointer(&oa)),
		uintptr(unsafe.Pointer(&iosb)),
		0,
		uintptr(fileAttrs),
		uintptr(ntFileShareAll),
		uintptr(createDisposition),
		uintptr(createOptions),
		0,
		0,
	)
	status := uint32(r1)
	if status != 0 {
		return syscall.InvalidHandle, status, fmt.Errorf("NtCreateFile(%q) failed with NTSTATUS 0x%08x", name, status)
	}
	return handle, 0, nil
}

func openPinnedRootDirWindows(workspaceDir string) (syscall.Handle, error) {
	absRoot, err := filepath.Abs(workspaceDir)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	rootPtr, err := syscall.UTF16PtrFromString(realRoot)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	access := uint32(ntFileListDirectory | ntFileTraverse | ntFileAddFile | ntFileAddSubdirectory | ntFileReadAttributes | ntSynchronize)
	flags := uint32(syscall.FILE_FLAG_BACKUP_SEMANTICS | winFileFlagOpenReparsePoint)
	h, err := syscall.CreateFile(rootPtr, access, ntFileShareAll, nil, syscall.OPEN_EXISTING, flags, 0)
	if err != nil {
		return syscall.InvalidHandle, fmt.Errorf("open scoped workspace root: %w", err)
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		_ = syscall.CloseHandle(h)
		return syscall.InvalidHandle, err
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = syscall.CloseHandle(h)
		return syscall.InvalidHandle, fmt.Errorf("%w: workspace root is a reparse point", ErrSymlinkEscaped)
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
		_ = syscall.CloseHandle(h)
		return syscall.InvalidHandle, fmt.Errorf("workspace root is not a directory")
	}
	return h, nil
}

func walkPinnedParentDirWindows(workspaceDir string, parentParts []string, createDirs bool) (syscall.Handle, error) {
	curDir, err := openPinnedRootDirWindows(workspaceDir)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	dirAccess := uint32(ntFileListDirectory | ntFileTraverse | ntFileAddFile | ntFileAddSubdirectory | ntFileReadAttributes | ntSynchronize)
	dirOpts := uint32(ntFileDirectoryFile | ntFileOpenReparsePoint | ntFileSynchronousIONonAlert)

	for _, part := range parentParts {
		nextDir, status, openErr := ntCreateFileRelative(curDir, part, dirAccess, syscall.FILE_ATTRIBUTE_DIRECTORY, ntFileOpen, dirOpts)
		if openErr != nil && status == ntStatusObjectNameNotFound && createDirs {
			nextDir, status, openErr = ntCreateFileRelative(curDir, part, dirAccess, syscall.FILE_ATTRIBUTE_DIRECTORY, ntFileCreate, dirOpts)
			if openErr != nil && status == ntStatusObjectNameCollision {
				nextDir, _, openErr = ntCreateFileRelative(curDir, part, dirAccess, syscall.FILE_ATTRIBUTE_DIRECTORY, ntFileOpen, dirOpts)
			}
		}
		if openErr != nil {
			_ = syscall.CloseHandle(curDir)
			return syscall.InvalidHandle, openErr
		}
		var info syscall.ByHandleFileInformation
		if err := syscall.GetFileInformationByHandle(nextDir, &info); err != nil {
			_ = syscall.CloseHandle(nextDir)
			_ = syscall.CloseHandle(curDir)
			return syscall.InvalidHandle, err
		}
		if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			_ = syscall.CloseHandle(nextDir)
			_ = syscall.CloseHandle(curDir)
			return syscall.InvalidHandle, fmt.Errorf("%w: directory component %q is a reparse point", ErrSymlinkEscaped, part)
		}
		if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
			_ = syscall.CloseHandle(nextDir)
			_ = syscall.CloseHandle(curDir)
			return syscall.InvalidHandle, fmt.Errorf("path component %q is not a directory", part)
		}
		_ = syscall.CloseHandle(curDir)
		curDir = nextDir
	}
	return curDir, nil
}

func markHandleForDeleteWindows(h syscall.Handle) {
	var del byte = 1
	_, _, _ = procSetFileInformationByHandl.Call(
		uintptr(h),
		uintptr(winFileDispositionInfo),
		uintptr(unsafe.Pointer(&del)),
		1,
	)
}

func renameHandleIntoDirWindows(tmpHandle syscall.Handle, leafName string) error {
	if leafName == "" || leafName == "." || leafName == ".." ||
		strings.ContainsAny(leafName, `\/:`) {
		return fmt.Errorf("invalid bare leaf name for same-directory atomic rename: %q", leafName)
	}
	u16, err := syscall.UTF16FromString(leafName)
	if err != nil {
		return err
	}
	nameByteLen := (len(u16) - 1) * 2
	ptrSize := int(unsafe.Sizeof(uintptr(0)))
	// Exact Windows FILE_RENAME_INFORMATION layout for native NtSetInformationFile(FileRenameInformation=10):
	// [0]           BOOLEAN ReplaceIfExists (padded to ptrSize)
	// [ptrSize]     HANDLE  RootDirectory = NULL (pure same-directory rename inside tmpHandle's pinned parent dir)
	// [ptrSize*2]   ULONG   FileNameLength (in bytes, excluding trailing NUL)
	// [ptrSize*2+4] WCHAR   FileName[...]  (bare leaf name with no path separators)
	fileNameOffset := ptrSize*2 + 4
	totalBytes := fileNameOffset + len(u16)*2
	// Allocate 8-byte aligned backing storage for FILE_RENAME_INFORMATION.
	words := make([]uint64, (totalBytes+7)/8)
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), totalBytes)
	buf[0] = 1 // ReplaceIfExists = TRUE
	// RootDirectory stays 0 (NULL): unlike kernel32 SetFileInformationByHandle (which converts relative names
	// against process CWD), native NtSetInformationFile treats RootDirectory==NULL + bare filename (no '\')
	// as a pure kernel same-directory rename inside tmpHandle's own parent directory, avoiding both CWD
	// dependence and RootDirectory handle translation failures (STATUS_INVALID_HANDLE 0xc0000008).
	*(*uint32)(unsafe.Pointer(&buf[ptrSize*2])) = uint32(nameByteLen)
	for i, ch := range u16 {
		*(*uint16)(unsafe.Pointer(&buf[fileNameOffset+i*2])) = ch
	}

	var iosb ntIOStatusBlock
	r1, _, _ := procNtSetInformationFile.Call(
		uintptr(tmpHandle),
		uintptr(unsafe.Pointer(&iosb)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(totalBytes),
		uintptr(ntFileRenameInformation),
	)
	if status := uint32(r1); status != 0 {
		return fmt.Errorf("NtSetInformationFile(FileRenameInformation, %q) failed with NTSTATUS 0x%08x", leafName, status)
	}
	return nil
}

func randomTempLeafName() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf(".taaf-tmp-%d-%s", os.Getpid(), hex.EncodeToString(b[:]))
}

func scopedWriteFileAtomicOS(workspaceDir string, parentParts []string, leafName string, data []byte, _ os.FileMode, fenceCheck func() error) error {
	parentDirHandle, err := walkPinnedParentDirWindows(workspaceDir, parentParts, true)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(parentDirHandle)

	// Create temp file directly inside the pinned parentDirHandle via NtCreateFile (never via CreateFileW path string).
	var tmpHandle syscall.Handle
	var createErr error
	tmpOpts := uint32(ntFileNonDirectoryFile | ntFileOpenReparsePoint | ntFileSynchronousIONonAlert)
	tmpAccess := uint32(ntGenericWrite | ntDelete | ntSynchronize | ntFileReadAttributes | ntFileWriteAttributes)
	for attempt := 0; attempt < 8; attempt++ {
		tmpLeaf := randomTempLeafName()
		var status uint32
		tmpHandle, status, createErr = ntCreateFileRelative(parentDirHandle, tmpLeaf, tmpAccess, syscall.FILE_ATTRIBUTE_NORMAL, ntFileCreate, tmpOpts)
		if createErr == nil {
			break
		}
		if status != ntStatusObjectNameCollision {
			return createErr
		}
	}
	if createErr != nil {
		return createErr
	}

	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			markHandleForDeleteWindows(tmpHandle)
		}
		_ = syscall.CloseHandle(tmpHandle)
	}()

	// Write full payload and flush to disk.
	written := 0
	for written < len(data) {
		n, wErr := syscall.Write(tmpHandle, data[written:])
		if wErr != nil {
			return fmt.Errorf("write scoped temp file: %w", wErr)
		}
		if n <= 0 {
			return fmt.Errorf("short write to scoped temp file")
		}
		written += n
	}
	if err := syscall.FlushFileBuffers(tmpHandle); err != nil {
		return fmt.Errorf("flush scoped temp file: %w", err)
	}

	// Re-verify live lease/cancel fence before replacing target.
	if fenceCheck != nil {
		if err := fenceCheck(); err != nil {
			return err
		}
	}

	// Verify existing leaf (if present) is neither a reparse point nor a directory.
	leafHandle, status, leafErr := ntCreateFileRelative(parentDirHandle, leafName, ntFileReadAttributes|ntSynchronize, 0, ntFileOpen, ntFileOpenReparsePoint|ntFileSynchronousIONonAlert)
	if leafErr == nil {
		var info syscall.ByHandleFileInformation
		infoErr := syscall.GetFileInformationByHandle(leafHandle, &info)
		_ = syscall.CloseHandle(leafHandle)
		if infoErr != nil {
			return infoErr
		}
		if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf("%w: target leaf %q is a reparse point", ErrSymlinkEscaped, leafName)
		}
		if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
			return fmt.Errorf("target leaf %q is a directory", leafName)
		}
	} else if status != ntStatusObjectNameNotFound {
		return leafErr
	}

	if err := renameHandleIntoDirWindows(tmpHandle, leafName); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}

func scopedOpenReadOnlyOS(workspaceDir string, parentParts []string, leafName string) (*os.File, error) {
	parentDirHandle, err := walkPinnedParentDirWindows(workspaceDir, parentParts, false)
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(parentDirHandle)

	h, _, err := ntCreateFileRelative(parentDirHandle, leafName, ntGenericRead|ntSynchronize|ntFileReadAttributes, 0, ntFileOpen, ntFileNonDirectoryFile|ntFileOpenReparsePoint|ntFileSynchronousIONonAlert)
	if err != nil {
		return nil, err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, err
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("%w: target leaf %q is a reparse point", ErrSymlinkEscaped, leafName)
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("target leaf %q is a directory", leafName)
	}
	return os.NewFile(uintptr(h), leafName), nil
}
