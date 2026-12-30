"""The three ways an SFPv1 entry can be stored, and the key-field conventions.

`str::` is not a key encoding: it selects BGT's string encryption for the entry,
which is a different mode from the SWCR blob `set_sound_decryption_key` uses, and
it is how a pack from a game that `string_decrypt`s its own sounds opens at all.

The plaintext case is the one to keep safe. "Looks encrypted" is not a test --
docker.pack's `create` and `help` are plain CP1251 Russian text whose high bytes
look like ciphertext -- so the string attempt has to be incapable of touching an
entry it does not open, which is what the CP1251 case below pins down.

Synthetic inputs only.
"""

import os
import sys

TOOLS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools")
sys.path.insert(0, TOOLS)

import bgt_pack  # noqa: E402
import bgt_string_crypt  # noqa: E402

PASSWORD = b"pack-pass"
SOUND = b"OggS" + bytes(range(64))
STRS = b"OggS" + bytes(range(64, 128))
#: What docker.pack actually holds in its two data entries: CP1251 Russian, plain.
CYRILLIC = "Игра: докер. Версия 000.".encode("cp1251")


def build(tmp_path):
    key = bgt_pack.password_key(PASSWORD)
    items = [
        ("data/level.txt", b'{"level": 3}'),
        ("sounds/beep.ogg", bgt_pack.encrypt_payload(SOUND, key)),
        ("sounds/str.ogg", bgt_string_crypt.string_encrypt(STRS, PASSWORD)),
        ("data/create.txt", CYRILLIC),
    ]
    path = os.path.join(str(tmp_path), "mixed.pack")
    with open(path, "wb") as fh:
        fh.write(bgt_pack.build(items))
    return path


def entries(path):
    _version, out = bgt_pack.parse(path, load_data=True)
    return {e.name: e for e in out}


def test_swcr_opens_with_the_password_and_with_the_key(tmp_path):
    e = entries(build(tmp_path))["sounds/beep.ogg"]
    assert e.encrypted
    assert bgt_pack.recover(e, password=PASSWORD) == (bgt_pack.SWCR, SOUND)
    assert bgt_pack.recover(e, key=bgt_pack.password_key(PASSWORD)) == (
        bgt_pack.SWCR, SOUND)


def test_swcr_with_the_wrong_password_reports_locked_not_garbage(tmp_path):
    e = entries(build(tmp_path))["sounds/beep.ogg"]
    mode, plain = bgt_pack.recover(e, password=b"wrong")
    assert mode == bgt_pack.SWCR
    assert plain is None


def test_string_mode_entry_opens_with_the_password(tmp_path):
    e = entries(build(tmp_path))["sounds/str.ogg"]
    assert not e.encrypted          # no SWCR magic: that is the whole point
    assert bgt_pack.recover(e, password=PASSWORD) == (bgt_pack.STRING, STRS)


def test_string_mode_entry_is_untouched_without_a_password(tmp_path):
    e = entries(build(tmp_path))["sounds/str.ogg"]
    assert bgt_pack.recover(e) == (bgt_pack.PLAIN, e.data)


def test_plain_cp1251_is_never_mangled(tmp_path):
    """A password is offered to every non-SWCR entry; this one must not change."""
    e = entries(build(tmp_path))["data/create.txt"]
    assert bgt_pack.recover(e, password=PASSWORD) == (bgt_pack.PLAIN, CYRILLIC)
    assert bgt_pack.recover(e, password=b"wrong") == (bgt_pack.PLAIN, CYRILLIC)


def test_extract_writes_all_three_and_names_what_it_could_not_open(tmp_path):
    path = build(tmp_path)
    out = os.path.join(str(tmp_path), "out")
    result = bgt_pack.extract(path, out, password=PASSWORD)
    assert (result[bgt_pack.SWCR], result[bgt_pack.STRING],
            result[bgt_pack.PLAIN]) == (1, 1, 2)
    assert result["locked"] == []
    with open(os.path.join(out, "sounds", "str.ogg"), "rb") as fh:
        assert fh.read() == STRS
    with open(os.path.join(out, "data", "create.txt"), "rb") as fh:
        assert fh.read() == CYRILLIC

    # Wrong password: the SWCR entry is refused, not written as ciphertext, and
    # the two string candidates are named rather than counted as success.
    bad = os.path.join(str(tmp_path), "bad")
    result = bgt_pack.extract(path, bad, password=b"wrong")
    assert result["locked"] == ["sounds/beep.ogg"]
    assert not os.path.exists(os.path.join(bad, "sounds", "beep.ogg"))
    assert set(result["unverified"]) == {"sounds/str.ogg", "data/create.txt",
                                         "data/level.txt"}


def test_extract_refuses_names_that_escape_the_output_folder(tmp_path):
    path = os.path.join(str(tmp_path), "evil.pack")
    with open(path, "wb") as fh:
        fh.write(bgt_pack.build([("../../escape.txt", b"x"),
                                 ("/etc/absolute", b"y"),
                                 ("ok/fine.txt", b"z")]))
    out = os.path.join(str(tmp_path), "out")
    result = bgt_pack.extract(path, out)
    assert result["refused"] == ["../../escape.txt", "/etc/absolute"]
    assert result["written"] == 1
    assert not os.path.exists(os.path.join(str(tmp_path), "escape.txt"))


def test_read_key_plain_and_hex():
    assert bgt_pack.read_key("secret") == (b"secret", False)
    assert bgt_pack.read_key("hex::736563726574") == (b"secret", False)
    assert bgt_pack.read_key("str::secret") == (b"secret", True)
    assert bgt_pack.read_key("str::hex::736563726574") == (b"secret", True)


def test_read_key_refuses_hex_before_str():
    """The readme is explicit: after hex decoding the str:: check cannot work."""
    try:
        bgt_pack.read_key("hex::str::736563726574")
    except bgt_pack.PackError:
        return
    raise AssertionError("hex::str:: was accepted")


def test_read_key_colon_key_goes_in_as_hex(tmp_path):
    """A key containing '::' is given as its hex, 3A being the colon."""
    assert bgt_pack.read_key("hex::613a3a62") == (b"a::b", False)


def test_read_key_from_a_file(tmp_path):
    keyfile = os.path.join(str(tmp_path), "gamekey.txt")
    with open(keyfile, "wb") as fh:
        fh.write(b"fromfile\r\n")
    assert bgt_pack.read_key("file::gamekey.txt", str(tmp_path)) == (
        b"fromfile", False)
    # A keyfile may itself carry the conventions.
    with open(keyfile, "wb") as fh:
        fh.write(b"str::fromfile")
    assert bgt_pack.read_key("file::gamekey.txt", str(tmp_path)) == (
        b"fromfile", True)
