#!/usr/bin/env python3
"""Writes samples/keepassxc/xml-rich.xml: a KeePass XML export with throwaway data that uses
every feature the round-trip test should cover. `make-keepassxc-samples.sh` has KeePassXC import
it, so the resulting .kdbx is written by KeePassXC itself. Output is deterministic."""
import base64, hashlib, struct, sys
from xml.sax.saxutils import escape

def uuid(name):  # stable UUID from a name
    return base64.b64encode(hashlib.md5(name.encode()).digest()).decode()

def ts(seconds):  # KDBX 4 timestamp: seconds since 0001-01-01, int64 LE, base64
    return base64.b64encode(struct.pack("<q", 63902000000 + seconds)).decode()

# 1x1 PNG
ICON = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="

def times(t, expires=False):
    return f"""<Times>
<LastModificationTime>{ts(t+5)}</LastModificationTime><CreationTime>{ts(t)}</CreationTime>
<LastAccessTime>{ts(t+9)}</LastAccessTime><ExpiryTime>{ts(t+86400)}</ExpiryTime>
<Expires>{expires}</Expires><UsageCount>{t % 7}</UsageCount><LocationChanged>{ts(t+1)}</LocationChanged>
</Times>"""

def strings(fields):
    out = []
    for key, (value, protected) in fields.items():
        attr = ' ProtectInMemory="True"' if protected else ""
        out.append(f"<String><Key>{escape(key)}</Key><Value{attr}>{escape(value)}</Value></String>")
    return "\n".join(out)

def custom_data(items):
    if not items:
        return ""
    body = "".join(
        f"<Item><Key>{escape(k)}</Key><Value>{escape(v)}</Value><LastModificationTime>{ts(700+i)}</LastModificationTime></Item>"
        for i, (k, v) in enumerate(items.items()))
    return f"<CustomData>{body}</CustomData>"

def entry(name, fields, t, *, tags="", icon=0, custom_icon=None, fg="", bg="", override="",
          autotype="", data=None, quality=None, prev_parent=None, expires=False, history=(), in_history=False):
    parts = [f"<UUID>{uuid(name)}</UUID>", f"<IconID>{icon}</IconID>"]
    if custom_icon:
        parts.append(f"<CustomIconUUID>{custom_icon}</CustomIconUUID>")
    parts += [f"<ForegroundColor>{fg}</ForegroundColor>", f"<BackgroundColor>{bg}</BackgroundColor>",
              f"<OverrideURL>{escape(override)}</OverrideURL>"]
    if quality is not None:
        parts.append(f"<QualityCheck>{quality}</QualityCheck>")
    parts.append(f"<Tags>{escape(tags)}</Tags>")
    if prev_parent:
        parts.append(f"<PreviousParentGroup>{prev_parent}</PreviousParentGroup>")
    parts += [times(t, expires), strings(fields), custom_data(data or {})]
    parts.append(autotype or "<AutoType><Enabled>True</Enabled><DataTransferObfuscation>0</DataTransferObfuscation><DefaultSequence/></AutoType>")
    if not in_history:
        parts.append("<History>" + "".join(history) + "</History>")
    return "<Entry>" + "\n".join(parts) + "</Entry>"

def group(name, t, children, *, icon=48, custom_icon=None, notes="", tags="", data=None,
          seq="", autotype="null", searching="null", expanded=True, prev_parent=None):
    parts = [f"<UUID>{uuid('group:' + name)}</UUID>", f"<Name>{escape(name)}</Name>",
             f"<Notes>{escape(notes)}</Notes>", f"<Tags>{escape(tags)}</Tags>", f"<IconID>{icon}</IconID>"]
    if custom_icon:
        parts.append(f"<CustomIconUUID>{custom_icon}</CustomIconUUID>")
    parts += [times(t), f"<IsExpanded>{expanded}</IsExpanded>",
              f"<DefaultAutoTypeSequence>{escape(seq)}</DefaultAutoTypeSequence>",
              f"<EnableAutoType>{autotype}</EnableAutoType>", f"<EnableSearching>{searching}</EnableSearching>",
              f"<LastTopVisibleEntry>{uuid('none') if False else 'AAAAAAAAAAAAAAAAAAAAAA=='}</LastTopVisibleEntry>"]
    if prev_parent:
        parts.append(f"<PreviousParentGroup>{prev_parent}</PreviousParentGroup>")
    parts.append(custom_data(data or {}))
    parts += children
    return "<Group>" + "\n".join(parts) + "</Group>"

icon_uuid = uuid("icon:one")
OTP = "otpauth://totp/Keedex:tester?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&issuer=Keedex"

totp_fields = {
    "Title": ("TOTP and custom fields", False), "UserName": ("tester", False),
    "Password": ("current-password", True), "URL": ("https://login.example.com", False),
    "Notes": ("Notes with <angle> & ampersand\nsecond line\ttabbed", False),
    "otp": (OTP, True),
    "Recovery codes": ("1111-2222\n3333-4444", True),
    "Account ID": ("ACC-0042", False),
    "Empty custom": ("", False),
    "KP2A_URL_1": ("https://alt.example.com", False),
}
old1 = dict(totp_fields, Password=("oldest-password", True)); del old1["Recovery codes"]
old2 = dict(totp_fields, Password=("older-password", True), UserName=("tester-old", False))
assoc = """<AutoType><Enabled>False</Enabled><DataTransferObfuscation>1</DataTransferObfuscation>
<DefaultSequence>{USERNAME}{TAB}{PASSWORD}{ENTER}</DefaultSequence>
<Association><Window>Example - *</Window><KeystrokeSequence>{PASSWORD}{ENTER}</KeystrokeSequence></Association>
<Association><Window>Second window</Window><KeystrokeSequence/></Association></AutoType>"""

e1 = entry("totp", totp_fields, 1000, tags="work;2fa;multi word tag", icon=12, custom_icon=icon_uuid,
           fg="#FF0000", bg="#00FF88", override="cmd://firefox {URL}", autotype=assoc, quality=False,
           prev_parent=uuid("group:Archive"), expires=True,
           data={"KeePassXC-Browser Settings": '{"Allow":["example.com"],"Deny":[],"Realm":""}',
                 "Vendor.Plugin.Key": "plugin value", "_LAST_MODIFIED": "Sun Dec 20 09:00:00 2026 GMT"},
           history=[entry("totp", old1, 400, tags="work", in_history=True),
                    entry("totp", old2, 700, tags="work;2fa", icon=12, in_history=True)])
e2 = entry("legacy-totp", {"Title": ("Legacy TOTP settings", False), "UserName": ("legacy", False),
           "Password": ("pw", True), "URL": ("", False), "Notes": ("", False),
           "TOTP Seed": ("GEZDGNBVGY3TQOJQ", True), "TOTP Settings": ("30;8", False)}, 2000, tags="2fa")
e3 = entry("passkey", {"Title": ("Passkey-style fields", False), "UserName": ("pk", False),
           "Password": ("", True), "URL": ("https://webauthn.example", False), "Notes": ("secret note", True),
           "KPEX_PASSKEY_USERNAME": ("pk", False), "KPEX_PASSKEY_RELYING_PARTY": ("webauthn.example", False),
           "KPEX_PASSKEY_CREDENTIAL_ID": ("Y3JlZGVudGlhbA", True),
           "KPEX_PASSKEY_PRIVATE_KEY_PEM": ("-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49\n-----END PRIVATE KEY-----", True),
           "KPEX_PASSKEY_USER_HANDLE": ("dXNlcg", True)}, 3000, tags="passkey")
e4 = entry("deep", {"Title": ("Deep entry", False), "UserName": ("deep", False), "Password": ("deep-pw", True),
           "URL": ("", False), "Notes": ("", False)}, 4000)
e5 = entry("binned", {"Title": ("Binned entry", False), "UserName": ("bin", False), "Password": ("bin-pw", True),
           "URL": ("", False), "Notes": ("", False)}, 5000, prev_parent=uuid("group:Accounts"))

root = group("Rich sample root", 100, [
    e2,
    group("Accounts", 200, [e1, e3, group("Nested", 300, [group("Deeper", 310, [e4], expanded=False)])],
          custom_icon=icon_uuid, notes="Group notes\nline two", tags="grouptag;second",
          data={"Vendor.Group.Key": "group plugin value"}, seq="{USERNAME}{TAB}{PASSWORD}{ENTER}",
          autotype="False", searching="True"),
    group("Archive", 220, [], searching="False", prev_parent=uuid("group:Accounts")),
    group("Recycle Bin", 240, [e5], icon=43, autotype="False", searching="False"),
], data={"Vendor.Root.Key": "root plugin value"})

doc = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<KeePassFile>
<Meta>
<Generator>keedex sample generator</Generator>
<DatabaseName>Rich sample</DatabaseName><DatabaseNameChanged>{ts(10)}</DatabaseNameChanged>
<DatabaseDescription>Throwaway data for round-trip tests</DatabaseDescription><DatabaseDescriptionChanged>{ts(11)}</DatabaseDescriptionChanged>
<DefaultUserName>default-user</DefaultUserName><DefaultUserNameChanged>{ts(12)}</DefaultUserNameChanged>
<MaintenanceHistoryDays>180</MaintenanceHistoryDays>
<Color>#3366FF</Color>
<MasterKeyChanged>{ts(13)}</MasterKeyChanged><MasterKeyChangeRec>90</MasterKeyChangeRec><MasterKeyChangeForce>365</MasterKeyChangeForce>
<MemoryProtection><ProtectTitle>False</ProtectTitle><ProtectUserName>False</ProtectUserName><ProtectPassword>True</ProtectPassword><ProtectURL>False</ProtectURL><ProtectNotes>True</ProtectNotes></MemoryProtection>
<CustomIcons><Icon><UUID>{icon_uuid}</UUID><Data>{ICON}</Data><Name>Tiny icon</Name><LastModificationTime>{ts(14)}</LastModificationTime></Icon></CustomIcons>
<RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>{uuid('group:Recycle Bin')}</RecycleBinUUID><RecycleBinChanged>{ts(15)}</RecycleBinChanged>
<EntryTemplatesGroup>{uuid('group:Archive')}</EntryTemplatesGroup><EntryTemplatesGroupChanged>{ts(16)}</EntryTemplatesGroupChanged>
<LastSelectedGroup>{uuid('group:Accounts')}</LastSelectedGroup><LastTopVisibleGroup>{uuid('group:Accounts')}</LastTopVisibleGroup>
<HistoryMaxItems>20</HistoryMaxItems><HistoryMaxSize>1048576</HistoryMaxSize>
<SettingsChanged>{ts(17)}</SettingsChanged>
{custom_data({"Vendor.Meta.Key": "meta plugin value", "KPXC_DECRYPTION_TIME_PREFERENCE": "100", "FDO_SECRETS_EXPOSED_GROUP": "{" + "00000000-0000-0000-0000-000000000000}"})}
</Meta>
<Root>
{root}
<DeletedObjects>
<DeletedObject><UUID>{uuid('deleted:1')}</UUID><DeletionTime>{ts(6000)}</DeletionTime></DeletedObject>
<DeletedObject><UUID>{uuid('deleted:2')}</UUID><DeletionTime>{ts(6001)}</DeletionTime></DeletedObject>
</DeletedObjects>
</Root>
</KeePassFile>
"""
open(sys.argv[1], "w", encoding="utf-8").write(doc)
