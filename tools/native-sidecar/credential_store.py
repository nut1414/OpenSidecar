"""User-bound Windows DPAPI storage; no plaintext key files."""
import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import uuid
import re


def device_directory(root, binding):
    """Separate replacement devices without moving or reusing legacy records."""
    if not isinstance(binding, str) or not re.fullmatch(r'[0-9a-f]{64}', binding):
        raise ValueError('Expected hashed USB binding')
    root = Path(root).resolve()
    result = root / 'devices' / binding
    # Refuse existing junctions/symlinks redirecting this storage namespace.
    if result.resolve() != result:
        raise ValueError('Redirected credential directory')
    return result


class Blob(ctypes.Structure):
    _fields_=[('size',wintypes.DWORD),('data',ctypes.POINTER(ctypes.c_ubyte))]


def dpapi(data, *, decrypt=False):
    if not isinstance(data,bytes) or not data or len(data)>65536:raise ValueError('Storage budget')
    backing=(ctypes.c_ubyte*len(data)).from_buffer_copy(data)
    source=Blob(len(data),backing);target=Blob()
    dll=ctypes.WinDLL('crypt32',use_last_error=True)
    function=dll.CryptUnprotectData if decrypt else dll.CryptProtectData
    function.argtypes=[ctypes.POINTER(Blob),ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,
                       ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(Blob)]
    function.restype=wintypes.BOOL
    # UI forbidden; no machine-wide flag: same Windows user only.
    if not function(ctypes.byref(source),None,None,None,None,1,ctypes.byref(target)):
        raise OSError('DPAPI operation failed')
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    kernel.LocalFree.argtypes=[ctypes.c_void_p];kernel.LocalFree.restype=ctypes.c_void_p
    try:return ctypes.string_at(target.data,target.size)
    finally:
        ctypes.memset(target.data,0,target.size)
        kernel.LocalFree(target.data)


class CredentialStore:
    def __init__(self, root, binding):
        self.root=Path(root).resolve();self.root.mkdir(parents=True,exist_ok=True)
        if any(self.root.glob('*.dpapi')):
            raise ValueError('Existing enrollment records require review; no automatic reenrollment')
        self.name=uuid.uuid4().hex
        self.binding=binding

    @classmethod
    def resume_pending(cls, root, binding):
        """Resume one uncertain M5 without creating or replacing an identity."""
        root=Path(root).resolve()
        files=list(root.glob('*.dpapi'))
        pending=[path for path in files if re.fullmatch(r'[0-9a-f]{32}\.pending\.dpapi',path.name)]
        if len(files)!=1 or len(pending)!=1:
            raise ValueError('Exactly one pending enrollment record required')
        raw=pending[0].read_bytes()
        if len(raw)>65536:raise ValueError('Credential file budget')
        record=json.loads(dpapi(raw,decrypt=True))
        if (not isinstance(record,dict) or record.get('version')!=1 or
                record.get('phase')!='pending' or record.get('usb_binding')!=binding or
                record.get('protocol')!='companion'):
            raise ValueError('Pending credential provenance mismatch')
        store=cls.__new__(cls);store.root=root;store.name=pending[0].name[:32];store.binding=binding
        return store,record

    def save(self, record, phase):
        if phase not in ('pending','result'):raise ValueError('Storage phase')
        payload={'version':1,'usb_binding':self.binding,'phase':phase,**record}
        protected=dpapi(json.dumps(payload,separators=(',',':')).encode())
        path=self.root/(self.name+'.'+phase+'.dpapi')
        with path.open('xb') as file:file.write(protected)
        # Verify decrypt/readback before permitting registration or reporting save.
        if dpapi(path.read_bytes(),decrypt=True)!=json.dumps(payload,separators=(',',':')).encode():
            raise ValueError('Storage readback mismatch')
        return path
