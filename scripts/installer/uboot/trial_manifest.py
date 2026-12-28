# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Opt-in early owner measurement for the signed, volatile unified volume test.

The owner measurement is derived from both signed inputs. It is not a
firmware identity or an authorization to use a disk. Recompute it on the
live verified devices before admitting Data, even if the tree is intact.
"""
import hashlib
import struct
import uuid

import rehearse_frozen_boot as frozen

SOURCE = '1c23c6c110e4b85d54c6d88b0a3083e76a92c852f62395512529bab39a3e0fb5'
DOMAIN = b'VerifiedRoot.OwnerBootSet.v1\0'


def prepare(template, mapping, proof):
    import iceland_volume_adt as group
    adt = group.adt
    chosen = {}
    offsets = adt._offsets(template, chosen=chosen)
    tag, key = b'owner-boot-manifest-domain', b'boot-manifest-hash'
    if key in chosen or tag in chosen:
        raise ValueError('existing boot identity')
    tree = group.prepare(template)
    pin, index = frozen.verify(mapping, proof)

    def volume(name, role):
        identity = uuid.UUID(group.IDS[name]).bytes
        data = b'OPD2513.FrozenVolume.v1\0' + bytes([role]) + identity + pin + index
        return hashlib.sha384(data).digest()

    digest = hashlib.sha384(DOMAIN + b'\x01' + volume('Macintosh HD', 1) +
                            b'\x02' + volume('Preboot', 16)).digest()
    header = chosen[b'name'][0] - adt.PROPERTY.size - adt.NODE.size
    end = (max(stop for _, stop in chosen.values()) + 3) & ~3
    n, _ = adt.NODE.unpack_from(tree, header)
    if n != len(chosen):
        raise ValueError('unexpected chosen count')
    extra = bytearray()
    for name, value in ((tag, DOMAIN), (key, digest)):
        extra.extend(adt.PROPERTY.pack(name, len(value)) + value + bytes(-len(value) % 4))
    out = tree[:header] + struct.pack('<I', n+2) + tree[header+4:end] + extra + tree[end:]
    adt.require_template(out)
    after = {}
    if adt._offsets(out, chosen=after) != offsets or set(after) != set(chosen) | {key, tag}:
        raise ValueError('unexpected early manifest layout')
    return out


CHECK = r'''	// The timed profile must already carry our exact owner measurement.
	// No path may publish, replace or repair either property here.
	OSData *tag = OSDynamicCast(OSData, chosen->getProperty("owner-boot-manifest-domain"));
	uint8_t actual[48];
	size_t actualSize = sizeof(actual);
	bool result = tag && tag->getLength() == sizeof(domain) &&
	    !memcmp(tag->getBytesNoCopy(), domain, sizeof(domain)) &&
	    IOGetBootManifestHash(reinterpret_cast<char *>(actual), &actualSize) &&
	    actualSize == sizeof(digest) && !memcmp(actual, digest, sizeof(digest));
	if (result) memcpy(native_owner_boot_manifest_hash, actual, sizeof(actual));
	IOLog("[Iceland] live owner measurement matched=%d\n", result ? 1 : 0);
'''


def transform(data):
    if type(data) is not bytes or hashlib.sha256(data).hexdigest() != SOURCE:
        raise ValueError('unexpected timed owner manifest source')
    text = data.decode()
    start = text.index('\t// Never replace an existing firmware/Apple identity')
    end = text.index('\tchosen->release();\n\tnative_owner_boot_manifest_status = result', start)
    return (text[:start] + CHECK + text[end:]).encode()
