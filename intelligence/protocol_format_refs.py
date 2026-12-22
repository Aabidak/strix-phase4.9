#!/usr/bin/env python3
"""
STRIX CTF Intelligence Architecture — Protocol & File-Format Reference Library
(`intelligence/protocol_format_refs.py`).

Structured offline reference database covering 36 core network protocols,
authentication standards, executable formats, bytecode containers, media files,
archives, databases, and cryptographic encodings.
"""
from __future__ import annotations

from typing import Any

# Tuple schema:
# (name, kind, spec_identifier, magic_hex, default_ports, key_fields, security_considerations, inspection_tools, category)
_RAW_REFS: list[tuple[str, str, str, str, tuple[int, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...], str]] = [
    ("HTTP/1.1", "protocol", "RFC 9110 / RFC 9112", "", (80, 8080),
     ("Request-Line (Method, Target, Version)", "Host header", "Content-Length / Transfer-Encoding", "Cookie / Set-Cookie", "Status-Code / Reason-Phrase"),
     ("Ambiguous CL/TE framing causes proxy desync", "Untrusted Host headers skew links/caches", "Missing Cache-Control leaks authenticated responses"),
     ("curl", "httpie", "mitmproxy", "tshark"), "web_security"),
    ("HTTP/2", "protocol", "RFC 9113 / RFC 7541 (HPACK)", "", (443, 8443),
     ("Connection preface (PRI * HTTP/2.0)", "Pseudo-headers (:method, :path, :authority, :status)", "Stream IDs & Multiplexing", "HEADERS / DATA / SETTINGS / WINDOW_UPDATE frames", "HPACK dynamic header compression"),
     ("HTTP/2-to-1.1 downgrade mismatches :authority vs Host", "h2c cleartext upgrade bypasses proxy policies", "Stream reset storms impact availability"),
     ("curl", "tshark", "wireshark"), "api_security"),
    ("WebSocket", "protocol", "RFC 6455", "", (80, 443),
     ("HTTP 101 Upgrade + Sec-WebSocket-Key/Accept", "FIN/RSV/Opcode (text=1, binary=2, close=8, ping=9, pong=10)", "4-byte XOR client-to-server Masking-Key", "7/16/64-bit Payload length"),
     ("Missing Origin check allows Cross-Site WebSocket Hijacking", "Auth checked only at handshake omits per-message checks", "Cleartext ws:// exposes session data"),
     ("playwright", "mitmproxy", "tshark", "python3"), "api_security"),
    ("JWT (JSON Web Token)", "auth_standard", "RFC 7519", "", (),
     ("Base64URL Header (alg, typ, kid, jku)", "Base64URL Payload Claims (iss, sub, aud, exp, nbf, iat, jti)", "Signature / Encryption segment"),
     ("Payload is encoded, NOT encrypted", "Unpinned alg permits 'none' or HS/RS confusion", "Missing aud/iss/exp checks allow cross-service replay"),
     ("python3", "jq", "cyberchef", "openssl"), "api_security"),
    ("JWS (JSON Web Signature)", "auth_standard", "RFC 7515", "", (),
     ("Compact Serialization (protected.payload.sig)", "JSON Serialization", "Algorithm identifiers (HS256, RS256, ES256, EdDSA)", "Critical header param (crit)"),
     ("Untrusted embedded jwk/jku/x5u bypasses pinned trust", "Weak HMAC keys weaken HS* signatures", "Verify raw protected header + payload bytes strictly"),
     ("python3", "jq", "openssl"), "api_security"),
    ("JWK / JWKS (JSON Web Key)", "auth_standard", "RFC 7517", "", (),
     ("kty (RSA, EC, OKP, oct)", "use (sig/enc), key_ops, alg, kid", "Public params (n, e / crv, x, y)", "Private params (d, p, q, dp, dq, qi — NEVER publish!)"),
     ("Publishing private parameters exposes signing keys completely", "Cache TTL must accommodate emergency key rotation", "Reject mismatched kty vs expected algorithm"),
     ("jq", "curl", "openssl", "python3"), "api_security"),
    ("OAuth 2.0 / OAuth 2.1", "auth_standard", "RFC 6749 / RFC 7636 / RFC 9700", "", (443,),
     ("client_id / redirect_uri / response_type", "state CSRF nonce", "PKCE code_challenge & code_verifier (S256)", "authorization_code / refresh_token / scope"),
     ("Non-exact redirect_uri allows auth-code leakage", "Missing state enables login CSRF", "Refresh tokens need rotation and reuse detection"),
     ("mitmproxy", "playwright", "curl", "jq"), "api_security"),
    ("OpenID Connect (OIDC Core)", "auth_standard", "OpenID Connect Core 1.0", "", (443,),
     ("Discovery /.well-known/openid-configuration", "ID Token JWT (iss, sub, aud, azp, exp, nonce)", "at_hash / c_hash", "email_verified claim"),
     ("Confusing Access Token with ID Token", "Auto-linking accounts without email_verified=true", "Missing nonce permits ID-token replay"),
     ("curl", "jq", "python3", "mitmproxy"), "api_security"),
    ("SAML 2.0", "auth_standard", "OASIS SAML 2.0 Core / Profiles", "", (443,),
     ("SAMLRequest / SAMLResponse (Deflate+Base64)", "Assertion / Subject / NameID / AttributeStatement", "XMLDSig Signature / Canonicalization", "InResponseTo / Recipient / NotOnOrAfter"),
     ("XML Signature Wrapping (XSW) splits signed vs parsed node", "XML DTD/XXE processing risks", "Comment truncation tricks change extracted NameID"),
     ("python3", "cyberchef", "ripgrep"), "api_security"),
    ("GraphQL", "protocol", "GraphQL Specification (Oct 2021)", "", (443, 4000),
     ("Schema (__schema, __type, queries, mutations, subscriptions)", "Selection sets & aliases", "Variables & fragments", "Resolvers & extensions.exception"),
     ("Missing resolver-level auth exposes nested edges", "Unbounded depth/alias/batching enables query DoS", "Verbose exceptions leak internal details"),
     ("curl", "jq", "mitmproxy", "python3"), "api_security"),
    ("CORS / Same-Origin Policy", "protocol", "WHATWG Fetch Standard", "", (),
     ("Origin request header", "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "OPTIONS preflight + Vary: Origin", "Access-Control-Expose-Headers"),
     ("Reflecting arbitrary Origin with Credentials: true breaks SOP", "Missing Vary: Origin poisons shared caches", "Trusting 'null' origin weakens sandboxed iframes"),
     ("curl", "playwright", "mitmproxy"), "web_security"),
    ("DNS (Domain Name System)", "protocol", "RFC 1035 / RFC 8484 (DoH)", "", (53, 853),
     ("Transaction ID & QR/OPCODE/RCODE flags", "Questions & Answers (A, AAAA, CNAME, TXT, MX, NS, CAA, SRV)", "Labels (<=63 bytes, total <=255 bytes)", "TTL & Authority/Additional sections"),
     ("High-entropy long labels/TXT records signal tunneling", "Dangling CNAME records risk subdomain takeover", "Unencrypted UDP 53 exposes queried hostnames"),
     ("tshark", "wireshark", "python3", "curl"), "network_forensics"),
    ("TLS 1.2 / TLS 1.3", "protocol", "RFC 5246 / RFC 8446", "", (443, 8443),
     ("ClientHello (SNI, ALPN, cipher suites, supported_versions, key_share)", "ServerHello & EncryptedExtensions", "Certificate chain & CertificateVerify", "Finished MAC & SessionTickets"),
     ("Legacy TLS 1.0/1.1/CBC/PKCS#1 v1.5 suffer downgrade/oracle flaws", "TLS 1.2 exposes server certificates in plaintext", "Forward-secret ECDHE requires SSLKEYLOGFILE for lab decryption"),
     ("openssl", "tshark", "wireshark"), "network_forensics"),
    ("TCP / IPv4 / IPv6", "protocol", "RFC 9293 / RFC 791 / RFC 8200", "", (),
     ("IP version, IHL, DSCP, Total Length, ID, Flags/Frag Offset, TTL, Protocol", "TCP src/dst port, Seq/Ack, Data Offset, SYN/ACK/FIN/RST/PSH/URG, Window, Options"),
     ("Overlapping IP fragments cause IDS/host divergence", "Reserved bits/TTL/IPID/window carry covert channels", "Parity firewall rules needed across IPv4 and IPv6"),
     ("tshark", "wireshark", "scapy"), "network_forensics"),
    ("ICMP / ICMPv6", "protocol", "RFC 792 / RFC 4443", "", (),
     ("Type (8=Echo Req, 0=Echo Reply, 3=Dest Unreach)", "Code, Checksum, Identifier, Sequence Number", "Data payload bytes", "ICMPv6 NDP RA/NS/NA options"),
     ("Echo payload carries exfiltrated/covert data", "Rogue IPv6 Router Advertisements redirect subnet traffic", "Filter Echo Req vs Reply separately to avoid duplicates"),
     ("tshark", "scapy", "wireshark"), "network_forensics"),
    ("FTP (File Transfer Protocol)", "protocol", "RFC 959", "", (20, 21),
     ("Control channel (USER, PASS, LIST, RETR, STOR, PASV, PORT)", "Dynamic data channel (ftp-data)", "ASCII vs Binary (TYPE I) transfer mode"),
     ("Transmits credentials and payloads in cleartext", "Dynamic PASV ports carry transferred files", "Prefer SFTP/FTPS"),
     ("tshark", "wireshark"), "network_forensics"),
    ("SMTP (Simple Mail Transfer)", "protocol", "RFC 5321 / RFC 2045 (MIME)", "", (25, 465, 587),
     ("EHLO, MAIL FROM, RCPT TO, DATA, STARTTLS", "Received hop headers (bottom-to-top)", "Authentication-Results (SPF/DKIM/DMARC)", "MIME boundary & Base64/quoted-printable parts"),
     ("Dot-stuffing alters leading periods during DATA capture", "Forged Display From differs from authenticated envelope", "STARTTLS downgrade risks require enforcement"),
     ("tshark", "python3", "ripgrep"), "network_forensics"),
    ("PCAP Classic Capture", "data_format", "libpcap Format", "d4c3b2a1", (),
     ("24-byte Global Header (magic, version, snaplen, linktype/DLT)", "16-byte Packet Record Header (ts_sec, ts_usec/nsec, incl_len, orig_len)", "Raw captured frame bytes"),
     ("Truncated snaplen drops payload tails", "Endianness/nanosecond magic variants (a1b2c3d4, 4d3cb2a1)", "Protect sensitive captures containing tokens"),
     ("tshark", "wireshark", "scapy", "file"), "network_forensics"),
    ("PCAPNG Next-Gen Capture", "data_format", "IETF PCAPNG Draft", "0a0d0d0a", (),
     ("Section Header Block (SHB)", "Interface Description Block (IDB)", "Enhanced Packet Block (EPB)", "Option TLVs including pkt_comment & interface metadata"),
     ("Option comments frequently hold CTF hints or internal metadata", "Converting to legacy PCAP silently strips comments", "Multiple interfaces may use different link types"),
     ("tshark", "wireshark", "strings", "python3"), "network_forensics"),
    ("ELF (Executable & Linkable)", "binary_format", "System V ABI / ELF64", "7f454c46", (),
     ("e_ident (class, endian, OS/ABI), e_type, e_machine, e_entry", "Program Headers (PT_LOAD, PT_INTERP, PT_DYNAMIC, PT_GNU_STACK, PT_GNU_RELRO)", "Section Headers (.text, .rodata, .data, .got.plt, .init_array, .symtab, .dynsym)"),
     ("Check NX, Full RELRO, Canary, PIE, FORTIFY flags", "Audit DT_RPATH/DT_RUNPATH/DT_NEEDED", "Inspect .init_array constructors executing before main"),
     ("file", "readelf", "objdump", "nm", "checksec", "ghidra"), "reverse_engineering"),
    ("PE / COFF (Portable Executable)", "binary_format", "Microsoft PE/COFF Spec", "4d5a", (),
     ("DOS Header (MZ) & e_lfanew -> PE\\x00\\x00 signature", "COFF Header & Optional Header (DllCharacteristics, EntryPoint, ImageBase)", "Section Table (.text, .rdata, .data, .rsrc, .reloc)", "Data Directories (Import/Export/TLS/LoadConfig/CLR)"),
     ("Verify ASLR/DEP/CFG/High-Entropy VA across EXE and DLLs", "Check TLS callbacks and trailing overlay bytes", "Compile timestamps are easily spoofed"),
     ("file", "exiftool", "radare2", "ghidra"), "reverse_engineering"),
    ("Mach-O (Thin / Fat Universal)", "binary_format", "Apple Mach-O Format", "cffaedfe", (),
     ("mach_header_64 (magic, cputype, ncmds, flags)", "Load Commands (LC_SEGMENT_64, LC_MAIN, LC_LOAD_DYLIB, LC_CODE_SIGNATURE)", "__TEXT / __DATA / __objc_methname sections", "Fat header 0xCAFEBABE shares bytes with Java .class"),
     ("Select the exact CPU slice before disassembly", "Inspect code-signature entitlements and hardened runtime", "Watch dylib hijacking flags"),
     ("file", "rizin", "radare2", "ghidra"), "reverse_engineering"),
    ("WebAssembly (WASM)", "binary_format", "W3C WASM Core 2.0", "0061736d", (),
     ("Magic (\\x00asm) + Version (01 00 00 00)", "Sections: Type(1), Import(2), Function(3), Memory(5), Export(7), Code(10), Data(11)", "LEB128 variable-length integers", "JS glue loader accessing linear memory"),
     ("Client-side WASM remains completely inspectable", "Secrets in Data segments extract trivially", "Inspect JS glue to trace input/output buffers"),
     ("file", "strings", "python3", "ripgrep"), "reverse_engineering"),
    ("Python `.pyc` Bytecode", "binary_format", "CPython Bytecode Cache", "", (),
     ("4-byte version magic number", "4-byte bitfield flags (Python 3.7+)", "8-byte timestamp/size or source hash (16 bytes total header)", "Marshaled code object (co_code, co_consts, co_names, co_varnames)"),
     ("Never run marshal.load/import on untrusted .pyc files on host", "Version mismatch breaks opcode tables", "Hardcoded secrets remain plaintext in co_consts"),
     ("python3", "file", "xxd"), "reverse_engineering"),
    ("Java `.class` Bytecode", "binary_format", "JVMS Class File Format", "cafebabe", (),
     ("Magic 0xCAFEBABE + minor/major version", "Constant Pool (strings, classes, refs)", "Access flags, this_class, super_class, interfaces", "Fields, Methods (Code attribute), Attributes"),
     ("Decompiles closely to source via jadx/javap", "Check major version vs fat Mach-O ambiguity", "Inspect inner classes and META-INF manifests inside JARs"),
     ("file", "jadx", "xxd"), "reverse_engineering"),
    ("Android DEX / APK", "binary_format", "Android Runtime / ZIP Spec", "6465780a", (),
     ("ZIP container holding AndroidManifest.xml (binary XML)", "classes*.dex (header, string_ids, type_ids, method_ids, class_defs)", "resources.arsc / res/ / assets/", "lib/<abi>/*.so native JNI libraries"),
     ("Audit exported components, debuggable/backup flags, and multidex", "Trace native RegisterNatives inside JNI_OnLoad", "Never embed API keys in APK resources"),
     ("apktool", "jadx", "readelf", "file"), "reverse_engineering"),
    ("PNG Image Format", "media_format", "ISO/IEC 15948 / W3C PNG", "89504e470d0a1a0a", (),
     ("8-byte signature", "Chunks: [4B BE length][4B ASCII type][data][4B CRC32]", "Critical: IHDR, PLTE, IDAT, IEND", "Ancillary: tEXt, zTXt, iTXt, tIME, pHYs"),
     ("CRC mismatches reveal tampered IHDR height/width", "Bytes after IEND+CRC conceal appended payloads", "Lossless RGB/RGBA preserves LSB bit-plane stego"),
     ("pngcheck", "zsteg", "exiftool", "binwalk", "xxd"), "steganography"),
    ("JPEG / JFIF / EXIF", "media_format", "ITU-T T.81 / EXIF 2.32", "ffd8ff", (),
     ("SOI (FF D8), APP0..APP15 (EXIF/XMP/ICC), DQT, DHT, SOF0, SOS", "Entropy-coded MCU scan data", "Embedded ThumbnailImage (has own FF D9!)", "Main EOI (FF D9)"),
     ("Strip EXIF GPS/camera/author tags and embedded thumbnails", "Check bytes past the final main EOI marker", "DCT transforms break naive LSB but allow steghide/outguess"),
     ("exiftool", "steghide", "binwalk", "xxd"), "steganography"),
    ("WAV / RIFF Audio", "media_format", "Microsoft RIFF / WAVE", "52494646", (),
     ("RIFF header + total LE size + 'WAVE'", "fmt  subchunk (audio format, channels, sample rate, bit depth)", "data subchunk (raw PCM samples)", "Optional LIST/INFO/custom subchunks"),
     ("Odd-sized subchunks require 1-byte pad", "Trailing bytes past declared RIFF size hide payloads", "Lossless PCM preserves LSB and ultrasonic spectrogram text"),
     ("file", "exiftool", "audacity", "ffmpeg", "xxd"), "steganography"),
    ("PDF Document", "media_format", "ISO 32000-2 (PDF 2.0)", "25504446", (),
     ("Header (%PDF-1.x/2.0)", "Numbered indirect objects (N 0 obj ... endobj) & FlateDecode streams", "Catalog, Pages, CropBox vs MediaBox, XRef / ObjStm", "Incremental updates separated by multiple %%EOF markers"),
     ("Earlier %%EOF revisions preserve deleted content", "Visual black-box redaction leaves live text intact", "Check /JS, /OpenAction, /EmbeddedFiles, and post-EOF overlays"),
     ("pdf-parser", "exiftool", "binwalk", "strings"), "digital_forensics"),
    ("ZIP Archive (+ OOXML/JAR/APK)", "archive_format", "PKWARE APPNOTE.TXT", "504b0304", (),
     ("Local File Headers (PK\\x03\\x04)", "Central Directory (PK\\x01\\x02) anchored from EOF", "End of Central Directory (PK\\x05\\x06) + archive comment", "Flags (encrypted), method (store/deflate), CRC32, sizes"),
     ("EOF-anchored directory enables PNG+ZIP/PDF+ZIP polyglots", "Guard extraction against Zip Slip and zip bombs", "Inspect archive/entry comment fields"),
     ("file", "binwalk", "python3", "xxd"), "digital_forensics"),
    ("GZIP Stream", "archive_format", "RFC 1952", "1f8b08", (),
     ("Magic 1F 8B, method 08 (deflate), FLG bits", "MTIME, XFL, OS byte", "Optional FNAME/FCOMMENT/FEXTRA", "DEFLATE blocks + CRC32 + ISIZE (mod 2^32)"),
     ("Optional header filename/comment holds forensic clues", "No fixed end magic requires streaming decode", "Enforce decompressed byte limits"),
     ("file", "binwalk", "python3", "xxd"), "digital_forensics"),
    ("TAR Archive", "archive_format", "POSIX ustar (IEEE 1003.1)", "", (),
     ("512-byte header blocks ('ustar' at offset 257)", "Filename, mode, uid/gid, octal size, mtime, checksum, typeflag", "Symlink/hardlink target fields", "Zeroed 1024-byte trailer"),
     ("Inspect symlinks and `..` paths strictly before extraction", "OCI container layers are tarballs using `.wh.*` whiteouts", "Check trailing bytes after EOF zero blocks"),
     ("file", "python3", "xxd"), "digital_forensics"),
    ("SQLite 3 Database", "data_format", "SQLite File Format 3", "53514c69746520666f726d6174", (),
     ("100-byte Database Header (page size, write/read version, freelist trunk)", "B-tree interior/leaf table & index pages", "Overflow pages & unallocated cell space", "Companion -wal / -shm / -journal files"),
     ("Open read-only (?mode=ro) to avoid checkpointing WAL", "Deleted rows persist on freelist/unallocated cells until VACUUM", "Copy DB + WAL + SHM together"),
     ("sqlite3", "xxd", "strings", "python3"), "digital_forensics"),
    ("Git Loose & Pack Objects", "data_format", "Git Object Store Format", "", (),
     ("Header '<type> <size>\\x00' + zlib-compressed body (SHA-1 addressed)", "Types: blob, tree, commit, tag", ".git/logs/* reflog & refs/", ".git/objects/pack/*.pack + *.idx"),
     ("Deleted secrets persist in history, reflogs, and unreachable blobs", "Never expose .git directories on public web servers", "Use git fsck --lost-found on read-only copy"),
     ("file", "python3", "ripgrep", "strings"), "digital_forensics"),
    ("ASN.1 / DER / PEM", "crypto_format", "ITU-T X.690 / RFC 7468", "3082", (),
     ("TLV triplets (Tag, Length, Value) in DER binary", "SEQUENCE (0x30), INTEGER (0x02), OBJECT IDENTIFIER (0x06), BIT STRING (0x03)", "PEM wraps Base64 DER inside -----BEGIN/END LABEL-----", "X.509, PKCS#1, PKCS#8, SPKI structures"),
     ("Parse with OpenSSL/ASN.1 libraries rather than regexes", "Check weak RSA exponents, key lengths, OIDs, and SANs", "Distinguish encrypted vs plaintext private key headers"),
     ("openssl", "python3", "cyberchef"), "cryptography"),
]


def _build_refs() -> list[dict[str, Any]]:
    refs: list[dict[str, Any]] = []
    for i, (name, kind, spec, magic, ports, fields, security, tools, cat) in enumerate(_RAW_REFS, start=1):
        refs.append(
            {
                "ref_id": f"REF-{i:02d}",
                "name": name,
                "kind": kind,
                "spec_identifier": spec,
                "magic_hex": magic,
                "default_ports": list(ports),
                "key_fields": list(fields),
                "security_considerations": list(security),
                "inspection_tools": list(tools),
                "category": cat,
            }
        )
    return refs


PROTOCOL_FORMAT_REFS: list[dict[str, Any]] = _build_refs()
REF_BY_ID: dict[str, dict[str, Any]] = {r["ref_id"]: r for r in PROTOCOL_FORMAT_REFS}


def lookup_ref(query: str) -> dict[str, Any] | None:
    """Look up a protocol/format reference by ID (`REF-01`), exact name, or substring match."""
    q = str(query or "").strip()
    if not q:
        return None
    up = q.upper()
    if up in REF_BY_ID:
        return REF_BY_ID[up]
    ql = q.lower()
    for r in PROTOCOL_FORMAT_REFS:
        if r["name"].lower() == ql:
            return r
    for r in PROTOCOL_FORMAT_REFS:
        if ql in r["name"].lower() or ql in r["spec_identifier"].lower() or (r["magic_hex"] and ql == r["magic_hex"].lower()):
            return r
    return None


def list_refs(*, kind: str | None = None, category: str | None = None) -> list[dict[str, Any]]:
    """List protocol/format references filtered by kind and/or category."""
    kn = kind.strip().lower() if kind else ""
    cn = category.strip().lower() if category else ""
    return [
        r for r in PROTOCOL_FORMAT_REFS
        if (not kn or r["kind"].lower() == kn) and (not cn or r["category"].lower() == cn)
    ]


def ref_stats() -> dict[str, Any]:
    by_kind: dict[str, int] = {}
    for r in PROTOCOL_FORMAT_REFS:
        by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + 1
    return {
        "total_refs": len(PROTOCOL_FORMAT_REFS),
        "unique_ids": len(REF_BY_ID),
        "by_kind": by_kind,
    }
