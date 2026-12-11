#!/usr/bin/env python3
"""Generate seed corpus for white-box IOCFUnserialize fuzzer.
These are valid and near-valid XML plist inputs that exercise
different parser paths in the actual IOCFUnserialize code."""

import os, struct, base64

SEED_DIR = "seeds_whitebox"
os.makedirs(SEED_DIR, exist_ok=True)

seeds = {}

# Valid dictionaries
seeds["dict_empty"] = b"<dict></dict>"
seeds["dict_one"] = b"<dict><key>foo</key><string>bar</string></dict>"
seeds["dict_nested"] = b"<dict><key>a</key><dict><key>b</key><string>c</string></dict></dict>"
seeds["dict_multi"] = b"<dict><key>k1</key><integer>42</integer><key>k2</key><true/><key>k3</key><data>AQID</data></dict>"

# Arrays
seeds["array_empty"] = b"<array></array>"
seeds["array_mixed"] = b"<array><string>hello</string><integer>99</integer><true/><data>AQID</data></array>"
seeds["array_nested"] = b"<array><array><array><string>deep</string></array></array></array>"

# Sets
seeds["set_empty"] = b"<set></set>"
seeds["set_mixed"] = b"<set><string>a</string><string>b</string><integer>1</integer></set>"

# Strings with entities
seeds["string_entities"] = b"<string>&amp;&lt;&gt;</string>"
seeds["string_empty"] = b"<string></string>"
seeds["string_long"] = b"<string>" + b"A" * 1024 + b"</string>"
seeds["string_unicode"] = b"<string>\xc3\xa9\xc3\xa0\xc3\xbc</string>"
seeds["string_null_inside"] = b"<string>before\x00after</string>"

# Numbers - decimal
seeds["num_zero"] = b"<integer>0</integer>"
seeds["num_positive"] = b"<integer>12345</integer>"
seeds["num_negative"] = b"<integer>-9999</integer>"
seeds["num_large"] = b"<integer>18446744073709551615</integer>"
seeds["num_hex"] = b"<integer>0xDEADBEEF</integer>"
seeds["num_hex_large"] = b"<integer>0xFFFFFFFFFFFFFFFF</integer>"
seeds["num_size_8"] = b'<integer size="8">255</integer>'
seeds["num_size_16"] = b'<integer size="16">65535</integer>'
seeds["num_size_32"] = b'<integer size="32">4294967295</integer>'
seeds["num_size_64"] = b'<integer size="64">18446744073709551615</integer>'

# Booleans
seeds["bool_true"] = b"<true/>"
seeds["bool_false"] = b"<false/>"

# Data (base64)
seeds["data_empty"] = b"<data></data>"
seeds["data_small"] = b"<data>AQIDBA==</data>"
seeds["data_medium"] = b"<data>" + base64.b64encode(b"\x00" * 256) + b"</data>"
seeds["data_padded"] = b"<data>YQ==</data>"
seeds["data_no_pad"] = b"<data>AQID</data>"
seeds["data_multiline"] = b"<data>\nAQID\nBAUG\n</data>"

# ID/IDREF cross-references (key parser feature)
seeds["idref_basic"] = b'<dict><key>obj</key><string ID="1">hello</string><key>ref</key><string IDREF="1"/></dict>'
seeds["idref_chain"] = b'<dict><key>a</key><integer ID="10">42</integer><key>b</key><integer IDREF="10"/><key>c</key><integer IDREF="10"/></dict>'
seeds["idref_nested"] = b'<dict ID="100"><key>x</key><dict IDREF="100"/></dict>'

# Comments and processing instructions
seeds["comment"] = b"<!-- comment --><string>val</string>"
seeds["comment_nested"] = b"<!-- outer <!-- inner --> --><string>val</string>"
seeds["pi"] = b"<?xml version=\"1.0\"?><dict><key>a</key><string>b</string></dict>"
seeds["doctype"] = b"<!DOCTYPE plist><dict><key>a</key><string>b</string></dict>"

# IOSurface-specific property patterns
seeds["iosurface_alloc"] = b"<dict><key>IOSurfaceAllocSize</key><integer>4096</integer><key>IOSurfaceWidth</key><integer>640</integer><key>IOSurfaceHeight</key><integer>480</integer><key>IOSurfaceBytesPerRow</key><integer>2560</integer><key>IOSurfacePixelFormat</key><integer>1111970369</integer></dict>"
seeds["iosurface_planes"] = b"<dict><key>IOSurfacePlaneInfo</key><array><dict><key>IOSurfacePlaneWidth</key><integer>640</integer><key>IOSurfacePlaneHeight</key><integer>480</integer><key>IOSurfacePlaneBytesPerRow</key><integer>640</integer><key>IOSurfacePlaneOffset</key><integer>0</integer><key>IOSurfacePlaneSize</key><integer>307200</integer></dict></array></dict>"

# Malformed inputs that should stress error handling
seeds["unclosed_dict"] = b"<dict><key>a</key><string>b</string>"
seeds["unclosed_array"] = b"<array><string>a</string>"
seeds["no_key_in_dict"] = b"<dict><string>orphan</string></dict>"
seeds["duplicate_keys"] = b"<dict><key>a</key><string>1</string><key>a</key><string>2</string></dict>"
seeds["empty_key"] = b"<dict><key></key><string>val</string></dict>"
seeds["unknown_tag"] = b"<foobar>content</foobar>"
seeds["mismatched_close"] = b"<dict><key>a</key></array>"
seeds["extra_close"] = b"<string>val</string></string>"
seeds["empty_input"] = b""
seeds["just_whitespace"] = b"   \n\t\n   "
seeds["bom_utf8"] = b"\xef\xbb\xbf<string>bom</string>"

# Deep nesting to test stack limits
for depth in [10, 50, 100, 200]:
    seeds[f"deep_dict_{depth}"] = b"<dict><key>k</key>" * depth + b"<string>leaf</string>" + b"</dict>" * depth
    seeds[f"deep_array_{depth}"] = b"<array>" * depth + b"<string>leaf</string>" + b"</array>" * depth

# Large number of keys
seeds["many_keys"] = b"<dict>" + b"".join(f"<key>k{i}</key><integer>{i}</integer>".encode() for i in range(100)) + b"</dict>"

# Integer edge cases
seeds["int_overflow_plus"] = b"<integer>99999999999999999999999999999999</integer>"
seeds["int_overflow_neg"] = b"<integer>-99999999999999999999999999999999</integer>"
seeds["int_just_minus"] = b"<integer>-</integer>"
seeds["int_just_0x"] = b"<integer>0x</integer>"
seeds["int_hex_overflow"] = b"<integer>0xFFFFFFFFFFFFFFFFFF</integer>"

# Base64 edge cases
seeds["data_invalid_b64"] = b"<data>!!!not-base64!!!</data>"
seeds["data_huge"] = b"<data>" + base64.b64encode(b"\xff" * 4096) + b"</data>"

n = 0
for name, content in seeds.items():
    path = os.path.join(SEED_DIR, name)
    with open(path, "wb") as f:
        f.write(content)
    n += 1

print(f"Generated {n} seeds in {SEED_DIR}/")
