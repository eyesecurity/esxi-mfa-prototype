#!/usr/bin/env python3
"""
mkvib.py — build ESXi VIBs and offline bundles with no VMware tooling.

WHY THIS EXISTS
    VMware's `vibauthor` is an x86-64 Linux tool distributed as an RPM and is
    not available for arm64 macOS. Rather than stand up a Docker/x86 build path
    just to package files, this reproduces the VIB and offline-bundle formats
    directly. It is pure stdlib Python and runs anywhere.

FORMAT PROVENANCE — this is NOT written from documentation
    Every structural detail below was reverse-engineered from a real, published,
    CommunitySupported VIB and its offline bundle:
        lamw/ghettoVCB release 2025_10_30
        vghetto-ghettoVCB-8x.vib                  (22256 bytes)
        vghetto-ghettoVCB-offline-bundle-8x.zip   (24620 bytes)
    All three payload checksums in that VIB's descriptor were recomputed and
    matched exactly, which confirms the checksum scheme implemented here.
    `selftest` re-verifies against that artifact if you pass it a copy.

VERIFIED FORMAT
    A .vib is an `ar` archive (magic "!<arch>\\n") with three members, in order:
        descriptor.xml    the XML manifest
        sig.pkcs7         PKCS#7 signature — ZERO LENGTH for CommunitySupported
        payload1          gzip'd tar of the file tree

    Payload checksums recorded in the descriptor:
        sha-256 of the COMPRESSED payload
        sha-256 of the UNCOMPRESSED tar, attribute verify-process="gunzip"
        sha-1   of the UNCOMPRESSED tar, attribute verify-process="gunzip"
    `size` on the <payload> element is the COMPRESSED size.

    Tar entries: paths relative to filesystem root with NO leading "/" or "./",
    explicit directory entries, uid=gid=0.

    Offline bundle zip layout:
        index.xml                                  <vendorList>
        vendor-index.xml                           <metaList>
        metadata.zip
            vmware.xml                             <metadataResponse> v3.0
            vendor-index.xml                       (same as above)
            bulletins/<bulletin-id>.xml
            vibs/<name>-<id>.xml                   descriptor + relative-path
                                                   + packed-size + checksum
        vib20/<name>/<vendor>_<type>_<name>_<version>.vib

    VIB filename and vibID are both <vendor>_<type>_<name>_<version>.

WHAT THIS TOOL DOES NOT DO
    It does not sign. A CommunitySupported VIB legitimately carries an empty
    sig.pkcs7, which is enough for lab iteration, and it is the only thing we
    can produce ourselves: signing at PartnerSupported or above is done by
    Broadcom, validated in the bootloader, and cannot be self-served.

    Consequences that must be understood before relying on output from this tool:
      * Installing requires a relaxed host acceptance level, or --force /
        --no-sig-check.
      * With UEFI Secure Boot enabled, an unsigned VIB is reported to cause a
        boot failure, and --force is disallowed. Do not install output from this
        tool on a Secure Boot host.
      * execInstalledOnly (on by default from ESXi 8.0) is documented to permit
        execution of binaries "packaged AND SIGNED as part of a valid VIB",
        which left open whether an UNSIGNED VIB's binaries are usable under it.
        Measured in this repo, on ESXi 8.0 Update 3 build-24677879: they are, at
        least for dlopen. pam_esximfa.so, delivered by an unsigned
        CommunitySupported VIB built with this tool, is loaded by sshd; a
        byte-identical copy of the same .so placed on the filesystem WITHOUT a
        VIB is refused. So VIB provenance is what execInstalledOnly checks, not
        the signature. See docs/esxi-mfa-design.md and GOTCHAS.md.
        Not tested for a standalone compiled executable, only for dlopen.

USAGE
    mkvib.py build   --spec spec.json --root payload/ --out dist/
    mkvib.py dissect <file.vib|bundle.zip>
    mkvib.py selftest [--reference vghetto-ghettoVCB-8x.vib]
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

# ---------------------------------------------------------------------------
# Acceptance levels. The descriptor uses short tokens; these are the four
# documented levels. Only "community" is producible without Broadcom signing.
# ---------------------------------------------------------------------------
ACCEPTANCE = {
    "community": "community",
    "partner": "partner",
    "vmware": "vmware",
    "certified": "certified",
    # tolerated aliases
    "communitysupported": "community",
    "partnersupported": "partner",
    "vmwareaccepted": "vmware",
    "vmwarecertified": "certified",
}

# Fixed epoch for reproducible builds. Overridable with SOURCE_DATE_EPOCH.
DEFAULT_EPOCH = 0


def source_epoch() -> int:
    v = os.environ.get("SOURCE_DATE_EPOCH")
    if v:
        try:
            return int(v)
        except ValueError:
            pass
    return DEFAULT_EPOCH


# ---------------------------------------------------------------------------
# Spec
# ---------------------------------------------------------------------------
@dataclass
class VibSpec:
    name: str
    version: str
    vendor: str
    summary: str
    description: str
    vib_type: str = "bootbank"
    acceptance: str = "community"
    release_date: str | None = None
    urls: dict[str, str] = field(default_factory=dict)
    maintenance_mode: bool = False
    live_install: bool = True
    live_remove: bool = True
    cimom_restart: bool = False
    stateless_ready: bool = True
    overlay: bool = False
    # bulletin metadata (offline bundle only)
    bulletin_id: str | None = None
    severity: str = "general"
    category: str = "security"
    urgency: str = "important"
    release_type: str = "extension"
    kb_url: str = "unknown"
    contact: str = "unknown"
    platform_version: str = "5.*"
    product_line: str = "embeddedEsx"

    @classmethod
    def from_json(cls, path: Path) -> "VibSpec":
        raw = json.loads(path.read_text())
        known = {f for f in cls.__dataclass_fields__}
        unknown = set(raw) - known
        if unknown:
            raise SystemExit(f"unknown spec keys: {sorted(unknown)}")
        spec = cls(**raw)
        if spec.acceptance.lower() not in ACCEPTANCE:
            raise SystemExit(
                f"acceptance must be one of {sorted(set(ACCEPTANCE))}, got {spec.acceptance!r}"
            )
        spec.acceptance = ACCEPTANCE[spec.acceptance.lower()]
        return spec

    @property
    def vib_id(self) -> str:
        return f"{self.vendor}_{self.vib_type}_{self.name}_{self.version}"

    @property
    def vib_filename(self) -> str:
        return f"{self.vib_id}.vib"

    def resolved_release_date(self) -> str:
        if self.release_date:
            return self.release_date
        return datetime.fromtimestamp(source_epoch(), tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S"
        )


# ---------------------------------------------------------------------------
# Payload
# ---------------------------------------------------------------------------
def build_payload(root: Path, epoch: int) -> tuple[bytes, bytes, list[str]]:
    """Tar+gzip `root` the way a VIB expects.

    Returns (compressed, uncompressed, file_list). file_list holds regular-file
    paths only — directories are in the tar but not in the descriptor's
    <file-list>, matching the reference VIB.
    """
    if not root.is_dir():
        raise SystemExit(f"payload root not found or not a directory: {root}")

    entries: list[tuple[str, Path]] = []
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            raise SystemExit(
                f"symlink in payload: {p}\n"
                "Symlinks are not handled here; the reference VIB contains none. "
                "Remove it or extend this tool deliberately."
            )
        rel = p.relative_to(root).as_posix()
        if not rel:
            continue
        entries.append((rel, p))

    if not entries:
        raise SystemExit(f"payload root is empty: {root}")

    raw = io.BytesIO()
    # No compression here; gzip is applied separately so we control its header.
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for rel, p in entries:
            ti = tf.gettarinfo(str(p), arcname=rel)
            # Deterministic + root-owned, as in the reference VIB.
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            ti.mtime = epoch
            if ti.isdir():
                ti.mode = 0o755
            else:
                # Executable bit preserved from the source tree; everything else
                # normalised so builds do not vary with the developer's umask.
                ti.mode = 0o755 if (p.stat().st_mode & 0o111) else 0o644
            if ti.isreg():
                with p.open("rb") as fh:
                    tf.addfile(ti, fh)
            else:
                tf.addfile(ti)

    uncompressed = raw.getvalue()

    # mtime=0 in the gzip header keeps the build byte-reproducible.
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9, mtime=epoch) as gz:
        gz.write(uncompressed)
    compressed = buf.getvalue()

    file_list = sorted(rel for rel, p in entries if p.is_file())
    return compressed, uncompressed, file_list


# ---------------------------------------------------------------------------
# descriptor.xml
# ---------------------------------------------------------------------------
def build_descriptor(
    spec: VibSpec, compressed: bytes, uncompressed: bytes, file_list: list[str]
) -> bytes:
    sha256_c = hashlib.sha256(compressed).hexdigest()
    sha256_u = hashlib.sha256(uncompressed).hexdigest()
    sha1_u = hashlib.sha1(uncompressed).hexdigest()

    urls = "".join(
        f'\n    <url key="{escape(k)}">{escape(v)}</url>' for k, v in spec.urls.items()
    )
    urls_block = f"<urls>{urls}\n  </urls>" if urls else "<urls/>"
    files = "".join(f"\n    <file>{escape(f)}</file>" for f in file_list)

    # Element order mirrors the reference VIB exactly.
    return f"""<vib version="5.0">
  <type>{spec.vib_type}</type>
  <name>{escape(spec.name)}</name>
  <version>{escape(spec.version)}</version>
  <vendor>{escape(spec.vendor)}</vendor>
  <summary>{escape(spec.summary)}</summary>
  <description>{escape(spec.description)}</description>
  <release-date>{spec.resolved_release_date()}</release-date>
  {urls_block}
  <relationships>
    <depends/>
    <conflicts/>
    <replaces/>
    <provides/>
    <compatibleWith/>
  </relationships>
  <software-tags/>
  <system-requires>
    <maintenance-mode>{str(spec.maintenance_mode).lower()}</maintenance-mode>
  </system-requires>
  <file-list>{files}
  </file-list>
  <acceptance-level>{spec.acceptance}</acceptance-level>
  <live-install-allowed>{str(spec.live_install).lower()}</live-install-allowed>
  <live-remove-allowed>{str(spec.live_remove).lower()}</live-remove-allowed>
  <cimom-restart>{str(spec.cimom_restart).lower()}</cimom-restart>
  <stateless-ready>{str(spec.stateless_ready).lower()}</stateless-ready>
  <overlay>{str(spec.overlay).lower()}</overlay>
  <payloads>
    <payload name="payload1" type="tgz" size="{len(compressed)}">
        <checksum checksum-type="sha-256">{sha256_c}</checksum>
        <checksum checksum-type="sha-256" verify-process="gunzip">{sha256_u}</checksum>
        <checksum checksum-type="sha-1" verify-process="gunzip">{sha1_u}</checksum>
    </payload>
  </payloads>
</vib>
""".encode()


# ---------------------------------------------------------------------------
# ar container
# ---------------------------------------------------------------------------
def ar_archive(members: list[tuple[str, bytes]], epoch: int) -> bytes:
    """Build a System V / GNU style `ar` archive.

    Header layout confirmed against the reference VIB:
        name 16 | mtime 12 | uid 6 | gid 6 | mode 8 | size 10 | magic 2
    Names carry a trailing '/' and are space padded. Members are padded to an
    even offset with '\\n'.
    """
    out = bytearray(b"!<arch>\n")
    for name, body in members:
        nm = (name + "/").ljust(16)
        if len(nm) > 16:
            raise SystemExit(f"ar member name too long for the short-name field: {name}")
        hdr = (
            nm
            + str(epoch).ljust(12)
            + "0".ljust(6)            # uid
            + "0".ljust(6)            # gid
            + "100644".ljust(8)       # mode, as in the reference VIB
            + str(len(body)).ljust(10)
            + "`\n"
        )
        assert len(hdr) == 60, len(hdr)
        out += hdr.encode()
        out += body
        if len(body) % 2:
            out += b"\n"
    return bytes(out)


def build_vib(spec: VibSpec, root: Path, epoch: int) -> tuple[bytes, dict]:
    compressed, uncompressed, file_list = build_payload(root, epoch)
    descriptor = build_descriptor(spec, compressed, uncompressed, file_list)
    # sig.pkcs7 is intentionally empty — see the module docstring.
    vib = ar_archive(
        [("descriptor.xml", descriptor), ("sig.pkcs7", b""), ("payload1", compressed)],
        epoch,
    )
    info = {
        "descriptor": descriptor.decode(),
        "file_list": file_list,
        "payload_compressed": len(compressed),
        "payload_uncompressed": len(uncompressed),
        "vib_size": len(vib),
        "vib_sha256": hashlib.sha256(vib).hexdigest(),
    }
    return vib, info


# ---------------------------------------------------------------------------
# Offline bundle
# ---------------------------------------------------------------------------
def _descriptor_oneline(spec: VibSpec, descriptor: str, vib: bytes, rel_path: str) -> str:
    """The vibs/*.xml entry: the descriptor plus depot placement fields.

    Reference emits this as a single line with <relative-path>, <packed-size>
    and a sha-256 of the whole .vib inserted after <software-tags/>, and with
    <file-list> sorted.
    """
    body = descriptor
    # Strip the XML declaration-free wrapper and re-emit compactly.
    body = "".join(line.strip() for line in body.strip().splitlines())
    insert = (
        f"<relative-path>{escape(rel_path)}</relative-path>"
        f"<packed-size>{len(vib)}</packed-size>"
        f'<checksum checksum-type="sha-256">{hashlib.sha256(vib).hexdigest()}</checksum>'
    )
    marker = "<software-tags/>"
    if marker not in body:
        raise SystemExit("internal: <software-tags/> marker missing from descriptor")
    return body.replace(marker, marker + insert, 1)


def build_bundle(spec: VibSpec, vib: bytes, descriptor: str, epoch: int) -> bytes:
    bulletin = spec.bulletin_id or spec.name
    rel_path = f"vib20/{spec.name}/{spec.vib_filename}"
    date_tz = spec.resolved_release_date()
    if not date_tz.endswith("+00:00"):
        date_tz += "+00:00"

    vendor_index = """<metaList>
  <metadata>
    <productId>%s</productId>
    <version>%s</version>
    <locale></locale>
    <url>metadata.zip</url>
    <channelName>default</channelName>
  </metadata>
</metaList>
""" % (spec.product_line, spec.platform_version)

    index = """<vendorList>
  <vendor>
    <name>%s</name>
    <code>Unknown</code>
    <indexfile>vendor-index.xml</indexfile>
    <patchUrl></patchUrl>
    <relativePath></relativePath>
    <content>
      <name>VMware ESX</name>
      <type>http://www.vmware.com/depotmanagement/esx</type>
    </content>
  </vendor>
</vendorList>
""" % escape(spec.vendor)

    bulletin_xml = (
        f"<bulletin><id>{escape(bulletin)}</id><vendor>{escape(spec.vendor)}</vendor>"
        f"<summary>{escape(spec.summary)}</summary><severity>{spec.severity}</severity>"
        f"<category>{spec.category}</category><urgency>{spec.urgency}</urgency>"
        f"<releaseType>{spec.release_type}</releaseType>"
        f"<description>{escape(spec.description)}</description>"
        f"<kbUrl>{escape(spec.kb_url)}</kbUrl><contact>{escape(spec.contact)}</contact>"
        f"<releaseDate>{date_tz}</releaseDate>"
        f'<platforms><softwarePlatform locale="" version="{spec.platform_version}"'
        f' productLineID="{spec.product_line}"/></platforms>'
        f"<vibList><vibID>{spec.vib_id}</vibID></vibList></bulletin>"
    )

    vmware_xml = f"""<metadataResponse>
  <version>3.0</version>
  <timestamp>{datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()}</timestamp>
  <bulletin>
    <id>{escape(bulletin)}</id>
    <vendor>{escape(spec.vendor)}</vendor>
    <summary>{escape(spec.summary)}</summary>
    <severity>{spec.severity}</severity>
    <category>{spec.category}</category>
    <urgency>{spec.urgency}</urgency>
    <releaseType>{spec.release_type}</releaseType>
    <description>{escape(spec.description)}</description>
    <kbUrl>{escape(spec.kb_url)}</kbUrl>
    <contact>{escape(spec.contact)}</contact>
    <releaseDate>{date_tz}</releaseDate>
    <platforms>
      <softwarePlatform locale="" version="{spec.platform_version}" productLineID="{spec.product_line}"/>
    </platforms>
    <vibList>
      <vib>
        <vibVersion>1.4.5</vibVersion>
        <vibID>{spec.vib_id}</vibID>
        <name>{escape(spec.name)}</name>
        <version>{escape(spec.version)}</version>
        <vendor>{escape(spec.vendor)}</vendor>
        <vibType>{spec.vib_type}</vibType>
        <summary>{escape(spec.summary)}</summary>
        <systemReqs>
          <maintenanceMode>{str(spec.maintenance_mode).lower()}</maintenanceMode>
          <swPlatform locale="" version="{spec.platform_version}" productLineID="{spec.product_line}"/>
        </systemReqs>
        <relationships>
          <depends/>
          <conflicts/>
          <replaces/>
          <provides/>
          <compatibleWith/>
        </relationships>
        <postInstall>
          <rebootRequired>false</rebootRequired>
          <hostdRestart>false</hostdRestart>
        </postInstall>
        <vibFile>
          <sourceUrl></sourceUrl>
          <relativePath>{escape(rel_path)}</relativePath>
          <packedSize>{len(vib)}</packedSize>
          <checksum>
            <checksumType>sha-256</checksumType>
            <checksum>{hashlib.sha256(vib).hexdigest()}</checksum>
          </checksum>
        </vibFile>
      </vib>
    </vibList>
  </bulletin>
</metadataResponse>
"""

    # Deterministic stand-in for the reference tool's random vibs/*.xml suffix.
    suffix = str(int.from_bytes(hashlib.sha256(spec.vib_id.encode()).digest()[:8], "big"))
    vib_meta = _descriptor_oneline(spec, descriptor, vib, rel_path)

    # The ZIP format cannot represent timestamps before 1980-01-01, so clamp.
    # tar and gzip still use the true epoch; only zip entry dates are floored.
    ZIP_EPOCH_FLOOR = 315532800  # 1980-01-01T00:00:00Z
    zdate = datetime.fromtimestamp(
        max(epoch, ZIP_EPOCH_FLOOR), tz=timezone.utc
    ).timetuple()[:6]

    def zwrite(zf: zipfile.ZipFile, name: str, data: bytes, mode: int = 0o644) -> None:
        zi = zipfile.ZipInfo(name, date_time=zdate)
        zi.external_attr = (0o100000 | mode) << 16
        zi.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(zi, data)

    meta_buf = io.BytesIO()
    with zipfile.ZipFile(meta_buf, "w") as mz:
        zwrite(mz, "vmware.xml", vmware_xml.encode())
        zwrite(mz, "vendor-index.xml", vendor_index.encode())
        zwrite(mz, f"bulletins/{bulletin}.xml", bulletin_xml.encode())
        zwrite(mz, f"vibs/{spec.name}-{suffix}.xml", vib_meta.encode())

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as bz:
        zwrite(bz, "metadata.zip", meta_buf.getvalue())
        zwrite(bz, "vendor-index.xml", vendor_index.encode())
        zwrite(bz, "index.xml", index.encode())
        zwrite(bz, rel_path, vib)
    return out.getvalue()


# ---------------------------------------------------------------------------
# Dissect / verify
# ---------------------------------------------------------------------------
def read_ar(data: bytes) -> dict[str, bytes]:
    if data[:8] != b"!<arch>\n":
        raise SystemExit("not an ar archive — is this really a .vib?")
    off, members = 8, {}
    while off < len(data):
        hdr = data[off : off + 60]
        if len(hdr) < 60:
            break
        name = hdr[0:16].decode().strip().rstrip("/")
        size = int(hdr[48:58].decode().strip())
        members[name] = data[off + 60 : off + 60 + size]
        off += 60 + size + (size % 2)
    return members


def dissect(path: Path) -> int:
    data = path.read_bytes()
    rc = 0

    if data[:2] == b"PK":
        print(f"== offline bundle: {path.name} ({len(data)} bytes)")
        z = zipfile.ZipFile(io.BytesIO(data))
        for i in z.infolist():
            print(f"   {i.file_size:>8}  {i.filename}")
        vibs = [n for n in z.namelist() if n.endswith(".vib")]
        for v in vibs:
            print(f"\n-- embedded {v}")
            rc |= _dissect_vib(z.read(v))
        for req in ("index.xml", "vendor-index.xml", "metadata.zip"):
            if req not in z.namelist():
                print(f"   MISSING required bundle member: {req}")
                rc = 1
        return rc

    print(f"== vib: {path.name} ({len(data)} bytes)")
    return _dissect_vib(data)


def _dissect_vib(data: bytes) -> int:
    rc = 0
    m = read_ar(data)
    print(f"   ar members: {', '.join(f'{k}({len(v)}B)' for k, v in m.items())}")

    for req in ("descriptor.xml", "sig.pkcs7", "payload1"):
        if req not in m:
            print(f"   MISSING required member: {req}")
            rc = 1
    if rc:
        return rc

    desc = m["descriptor.xml"].decode()
    import re

    def one(tag: str) -> str:
        g = re.search(rf"<{tag}>(.*?)</{tag}>", desc, re.S)
        return g.group(1).strip() if g else "?"

    print(f"   name={one('name')} version={one('version')} vendor={one('vendor')}")
    print(f"   type={one('type')} acceptance={one('acceptance-level')}")
    print(f"   sig.pkcs7 length={len(m['sig.pkcs7'])}"
          f"{'  (unsigned — CommunitySupported)' if not m['sig.pkcs7'] else ''}")

    payload = m["payload1"]
    claims = dict(
        size=re.search(r'<payload[^>]*size="(\d+)"', desc).group(1),
        c256=re.search(r'<checksum checksum-type="sha-256">([0-9a-f]+)</checksum>', desc).group(1),
    )
    gz = re.findall(
        r'<checksum checksum-type="(sha-256|sha-1)" verify-process="gunzip">([0-9a-f]+)</checksum>',
        desc,
    )

    checks = [
        ("payload size", str(len(payload)), claims["size"]),
        ("sha-256 (compressed)", hashlib.sha256(payload).hexdigest(), claims["c256"]),
    ]
    try:
        raw = gzip.decompress(payload)
        for algo, claimed in gz:
            actual = (hashlib.sha256 if algo == "sha-256" else hashlib.sha1)(raw).hexdigest()
            checks.append((f"{algo} (gunzipped)", actual, claimed))
    except Exception as e:  # noqa: BLE001
        print(f"   payload gunzip FAILED: {e}")
        return 1

    for label, actual, claimed in checks:
        ok = actual == claimed
        rc |= 0 if ok else 1
        print(f"   {'OK  ' if ok else 'FAIL'} {label}: {actual}"
              + ("" if ok else f"\n        descriptor claims: {claimed}"))

    print("   payload contents:")
    tf = tarfile.open(fileobj=io.BytesIO(raw))
    listed = set()
    for ti in tf.getmembers():
        print(f"      {ti.mode:04o} {'d' if ti.isdir() else 'f'} "
              f"uid={ti.uid} gid={ti.gid} {ti.size:>8}  {ti.name}")
        if ti.isreg():
            listed.add(ti.name)

    declared = set(re.findall(r"<file>(.*?)</file>", desc, re.S))
    declared = {d.strip() for d in declared}
    if declared != listed:
        print(f"   FAIL <file-list> does not match tar contents")
        print(f"        only in file-list: {sorted(declared - listed)}")
        print(f"        only in payload  : {sorted(listed - declared)}")
        rc = 1
    else:
        print(f"   OK   <file-list> matches payload ({len(listed)} files)")
    return rc


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------
def selftest(reference: Path | None) -> int:
    import shutil
    import tempfile

    rc = 0
    print("== selftest: round-trip a synthetic VIB")
    tmp = Path(tempfile.mkdtemp())
    try:
        root = tmp / "payload"
        (root / "opt/demotool/bin").mkdir(parents=True)
        (root / "etc/init.d").mkdir(parents=True)
        (root / "opt/demotool/bin/demotoold").write_text("#!/bin/sh\nexit 0\n")
        (root / "opt/demotool/bin/demotoold").chmod(0o755)
        (root / "etc/init.d/demotool").write_text("#!/bin/sh\n# chkconfig: on 99 10\nexit 0\n")
        (root / "etc/init.d/demotool").chmod(0o755)
        (root / "opt/demotool/demotool.conf").write_text("mode=observe\n")

        spec = VibSpec(
            name="demotool",
            version="0.0.1-0.0.1",
            vendor="ExampleVendor",
            summary="selftest",
            description="selftest build",
            acceptance="community",
        )
        epoch = 0
        vib, info = build_vib(spec, root, epoch)
        bundle = build_bundle(spec, vib, info["descriptor"], epoch)

        vp, bp = tmp / spec.vib_filename, tmp / "bundle.zip"
        vp.write_bytes(vib)
        bp.write_bytes(bundle)

        rc |= dissect(vp)
        print()
        rc |= dissect(bp)

        # Determinism: rebuilding must be byte-identical.
        vib2, info2 = build_vib(spec, root, epoch)
        same = vib2 == vib
        print(f"\n   {'OK  ' if same else 'FAIL'} rebuild is byte-identical "
              f"(reproducible build)")
        rc |= 0 if same else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    if reference and reference.exists():
        print(f"\n== selftest: verify parser against reference {reference.name}")
        r = dissect(reference)
        print(f"   reference verification {'PASSED' if r == 0 else 'FAILED'}")
        rc |= r
    elif reference:
        print(f"\n   (reference {reference} not found — skipping)")

    print(f"\n== selftest {'PASSED' if rc == 0 else 'FAILED'}")
    return rc


# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="build a .vib and an offline bundle")
    b.add_argument("--spec", type=Path, required=True)
    b.add_argument("--root", type=Path, required=True, help="payload tree root")
    b.add_argument("--out", type=Path, default=Path("dist"))

    d = sub.add_parser("dissect", help="inspect and verify a .vib or bundle")
    d.add_argument("path", type=Path)

    s = sub.add_parser("selftest", help="build, verify and check reproducibility")
    s.add_argument("--reference", type=Path, default=None,
                   help="a known-good .vib to validate the parser against")

    a = ap.parse_args()
    if a.cmd == "dissect":
        return dissect(a.path)
    if a.cmd == "selftest":
        return selftest(a.reference)

    spec = VibSpec.from_json(a.spec)
    epoch = source_epoch()
    vib, info = build_vib(spec, a.root, epoch)
    bundle = build_bundle(spec, vib, info["descriptor"], epoch)

    a.out.mkdir(parents=True, exist_ok=True)
    vp = a.out / spec.vib_filename
    bp = a.out / f"{spec.name}-offline-bundle-{spec.version}.zip"
    vp.write_bytes(vib)
    bp.write_bytes(bundle)

    print(f"vib     {vp}  ({len(vib)} bytes, sha256 {info['vib_sha256'][:16]}…)")
    print(f"bundle  {bp}  ({len(bundle)} bytes)")
    print(f"files   {len(info['file_list'])}: {', '.join(info['file_list'])}")
    if spec.acceptance == "community":
        print("\nNOTE unsigned (CommunitySupported). Install needs --no-sig-check or a")
        print("     relaxed host acceptance level. Do NOT install on a Secure Boot host.")
        print("     execInstalledOnly does accept an unsigned VIB's payload for dlopen")
        print("     (measured on 8.0U3 build-24677879); standalone binaries untested.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
