#!/usr/bin/env python3
#
# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
#
# Check Qt source strings and translation catalogs.

import argparse
import html
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET


MOJIBAKE_PATTERNS = [
    # UTF-8 punctuation decoded as Windows-1252/Latin-1.
    "\u00e2\u20ac\u00a6",  # ...
    "\u00e2\u20ac\u2122",  # right apostrophe
    "\u00e2\u20ac\u0153",  # left quote
    "\u00e2\u20ac\u009d",  # right quote
    "\u00e2\u20ac\u201c",  # en dash
    "\u00e2\u20ac\u201d",  # em dash
    # Common Western accented letters decoded as Windows-1252/Latin-1.
    "\u00c3[\u00a0-\u00bf]",
    "\u00c2[\u00a0-\u00bf]",
    "\ufffd",
]

V4_TRANSLATION_GUARDS = [
    "Source address unavailable",
    "%1 input addresses",
    "Show input addresses",
    "Hide input addresses",
    "Some input addresses are unavailable.",
    "Wallet loading failed.",
    "Some blocks required for complete wallet recovery have been pruned. To reconstruct your wallet and its complete history, use a non-pruned node or perform a full resynchronization. This requires downloading data, time and disk space. No resynchronization has been started.",
    "The Orchard index cannot catch up because required blocks have been pruned. To recover Orchard functionality, use a non-pruned node or explicitly rebuild with -reindex and -prune=0. This requires downloading data, time and disk space. No resynchronization has been started. To continue without Orchard, restart with -orchardindex=0; private balances and spending will be unavailable.",
    "Warning: If you encrypt your wallet and lose your passphrase, you will <b>LOSE ALL OF YOUR NITO</b>!",
    "Are you sure you wish to encrypt your wallet?",
    "Remember that encrypting your wallet cannot fully protect your NITO from being stolen by malware infecting your computer.",
    "Wallet to be encrypted",
    "Your wallet is about to be encrypted. ",
    "This operation needs your wallet passphrase to unlock the wallet.",
    "Opening Wallet <b>%1</b>...",
    "Recent transactions may not yet be visible, and therefore your wallet's balance might be incorrect. This information will be correct once your wallet has finished synchronizing with the Nito network, as detailed below.",
    "Attempting to spend NITO affected by not-yet-displayed transactions will not be accepted by the network.",
    "Enable private Bech32x receiving addresses",
    "Show Bech32x private receiving addresses, private balances and private balance controls after the activation block.",
    "Spend Bech32x private notes. Leave unchecked to spend transparent UTXOs.",
    "Nito.network private transactions activate at block %1. Current block: %2.",
    "Nito.network private transactions are not active on this network.",
    "Bech32x (Orchard)",
    "Generates a Bech32x Orchard receiving address starting with nito1x.",
    "Funding source",
    "Private balance",
    "Transparent balance",
    "To review recipient list click \"Show Details...\"",
    "Show Details...",
    "Hide Details...",
    "Multiple recipients",
    "multiple recipients",
    "The private wallet index is not available. Restart Nito Core with private wallet indexing enabled (-orchardindex=1) before using Bech32x wallet features.",
    "Private receiving address metadata is not available yet for this encrypted wallet. Unlock the wallet once or restore it from the recovery phrase to prepare private receiving addresses.",
    "Recovery Phrase",
    "Show Recovery Phrase",
    "The recovery phrase controls the funds derived from its documented scope. Keep wallet.dat backups for V3 or imported transparent keys. Only reveal the phrase in a private place and store it offline.",
    "Write these words down in order. Anyone with this phrase can spend the funds it covers. A wallet upgraded from V3 still requires its wallet.dat backup for older transparent keys.",
    "Internal transfer",
    "own wallet",
]

FORBIDDEN_TRANSLATION_SOURCES = [
    "Warning: If you encrypt your wallet and lose your passphrase, you will <b>LOSE ALL OF YOUR NITOS</b>!",
    "Warning: If you encrypt your wallet and lose your passphrase, you will <b>LOSE ALL OF YOUR NITOSHI</b>!",
    "Remember that encrypting your wallet cannot fully protect your nitos from being stolen by malware infecting your computer.",
    "Loading wallets...",
    "Loading wallets…",
    "Loading wallets?",
    "Opening Wallet <b>%1</b>…",
    "Attempting to spend nitos that are affected by not-yet-displayed transactions will not be accepted by the network.",
    "Recent transactions may not yet be visible, and therefore your wallet's balance might be incorrect. This information will be correct once your wallet has finished synchronizing with the nito network, as detailed below.",
    "The Orchard index is not available. Restart Nito Core with -orchardindex=1 before rebuilding private transaction history.",
    "The Orchard index is being prepared. Progress: %.1f%% (%d/%d). Try again in a few minutes before rebuilding private transaction history.",
    "The transparent history index is being prepared. Enable transparent history indexing and wait until it is synced before rebuilding wallet history.",
    "NITOtrings.cpp",
]

TOP_TRANSLATION_FILES = {
    "nito_ar.ts",
    "nito_de.ts",
    "nito_en.ts",
    "nito_es.ts",
    "nito_fr.ts",
    "nito_id.ts",
    "nito_it.ts",
    "nito_ja.ts",
    "nito_ko.ts",
    "nito_nl.ts",
    "nito_pl.ts",
    "nito_pt.ts",
    "nito_pt_BR.ts",
    "nito_ru.ts",
    "nito_tr.ts",
    "nito_uk.ts",
    "nito_zh.ts",
    "nito_zh-Hans.ts",
    "nito_zh_CN.ts",
}

# Qt looks up the source in its exact context. For example, a translation
# of "Cancel" in another dialog will not be used by SendCoinsDialog.
PRIVATE_SEND_MESSAGES = {
    "OptionsDialog": {
        "Threads for Orchard proofs",
        "Automatic",
        "Limit CPU threads for creating private transaction proofs. Automatic uses up to %1 available threads.",
    },
    "SendCoinsDialog": {
        "Available:",
        "Cancel",
        "Inputs…",
        "Use private balance",
        "Private notes",
        "Maximum in one transaction after fees: %1",
        "Use maximum",
        "Consolidate notes",
        "Combine confirmed notes in groups of up to %1. Keep any single note.",
        "The wallet will sign each transfer to itself. No recipient will be paid.",
        "Sign and send",
        "Total private balance: %1",
        "Private notes: %1",
        "Continue",
        "Confirm consolidation",
        "Consolidate notes or reduce the amount to send this payment.",
        "Immediate maximum unavailable",
        "Wait for all transfers to confirm, then open “Consolidate notes” again. Review the new fees before signing the next stage.",
        "Wait for pending private transactions to confirm, then review the plan again.",
        "Cannot consolidate at the current fee rate. Check the fees and available notes.",
        "Consolidation stopped. Transfers already submitted cannot be cancelled.",
        "The wallet is locked. Unlock it and review the plan again before signing.",
        "Check the transaction history before trying again.",
        "Transaction creation failed!",
        "Transactions to your own wallet: %1",
        "Total consolidation fees: %1",
        "The recipient will not be paid. Wait for confirmation, then review your payment again.",
        "Select at most %1 confirmed private notes.",
        "Reduce the number of private recipients.",
        "Preparing private transaction…",
        "Consolidating private notes (%1/%2)…",
        "Elapsed time: %1",
        "Consolidation transactions submitted: %1 of %2.",
        "The fee or selected notes changed. Review the remaining balance before trying again.",
    },
    "WalletModel": {"Transaction creation failed!"},
    "nito-core": {
        "Invalid value for -orchardthreads. Use 0 for automatic selection or 1 to 16 for a fixed limit.",
        "Private transaction would exceed the maximum Orchard action count.",
        "Private shielding transaction would exceed the maximum Orchard action count.",
        "No spendable private notes are available.",
        "Private funds are waiting for confirmation. Wait for the next block before spending private notes.",
        "The selected private notes are waiting for confirmation. Wait for the next block before spending them.",
        "The selected private notes do not cover the transaction target.",
        "Some private funds are still waiting for confirmation. Wait for the next block or spend a smaller confirmed amount.",
        "Insufficient confirmed private funds. Available private balance: %s; required: %s.",
        "A selected private note has already been spent by another transaction. Wait for the wallet to synchronize or for the next block, then create a new private transaction.",
    },
}

VISIBLE_SYNC_TRANSLATION_GUARDS = [
    "Synchronizing with network…",
    "Connecting to peers…",
    "Number of blocks left",
    "Last block time",
    "Progress",
    "Progress increase per hour",
    "Estimated time left until synced",
    "Hide",
]

TOP_MUST_TRANSLATE_GUARDS = {
    "Source address unavailable",
    "%1 input addresses",
    "Show input addresses",
    "Hide input addresses",
    "Some input addresses are unavailable.",
    "Wallet loading failed.",
    "Some blocks required for complete wallet recovery have been pruned. To reconstruct your wallet and its complete history, use a non-pruned node or perform a full resynchronization. This requires downloading data, time and disk space. No resynchronization has been started.",
    "The Orchard index cannot catch up because required blocks have been pruned. To recover Orchard functionality, use a non-pruned node or explicitly rebuild with -reindex and -prune=0. This requires downloading data, time and disk space. No resynchronization has been started. To continue without Orchard, restart with -orchardindex=0; private balances and spending will be unavailable.",
    "Warning: If you encrypt your wallet and lose your passphrase, you will <b>LOSE ALL OF YOUR NITO</b>!",
    "Are you sure you wish to encrypt your wallet?",
    "Remember that encrypting your wallet cannot fully protect your NITO from being stolen by malware infecting your computer.",
    "Wallet to be encrypted",
    "Your wallet is about to be encrypted. ",
    "This operation needs your wallet passphrase to unlock the wallet.",
    "Opening Wallet <b>%1</b>...",
    "Recent transactions may not yet be visible, and therefore your wallet's balance might be incorrect. This information will be correct once your wallet has finished synchronizing with the Nito network, as detailed below.",
    "Attempting to spend NITO affected by not-yet-displayed transactions will not be accepted by the network.",
    "Enable private Bech32x receiving addresses",
    "Show Bech32x private receiving addresses, private balances and private balance controls after the activation block.",
    "Spend Bech32x private notes. Leave unchecked to spend transparent UTXOs.",
    "Wallet scan in progress. Transparent and private balances may still be loading.",
    "Generates a Bech32x Orchard receiving address starting with nito1x.",
    "Funding source",
    "Private balance",
    "Transparent balance",
    "To review recipient list click \"Show Details...\"",
    "Show Details...",
    "Hide Details...",
    "Multiple recipients",
    "multiple recipients",
    "The private wallet index is not available. Restart Nito Core with private wallet indexing enabled (-orchardindex=1) before using Bech32x wallet features.",
    "Bech32x private note",
    "Bech32x to transparent",
    "Private receiving address metadata is not available yet for this encrypted wallet. Unlock the wallet once or restore it from the recovery phrase to prepare private receiving addresses.",
    "Recovery Phrase",
    "Show Recovery Phrase",
    "The recovery phrase controls the funds derived from its documented scope. Keep wallet.dat backups for V3 or imported transparent keys. Only reveal the phrase in a private place and store it offline.",
    "Write these words down in order. Anyone with this phrase can spend the funds it covers. A wallet upgraded from V3 still requires its wallet.dat backup for older transparent keys.",
}


def xml_escape_source(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def locale_base(path):
    locale = path.stem.removeprefix("nito_")
    if locale.startswith("zh"):
        return "zh"
    return locale.split("_", 1)[0].split("-", 1)[0]


def has_placeholder_corruption(text):
    text = html.unescape(text)
    return bool(
        re.search(r"\?{2,}", text)
        or re.search(r"[A-Za-zÀ-ÿ]\?[A-Za-zÀ-ÿ]", text)
        or re.search(r"\?[A-Za-zÀ-ÿ]", text)
    )


def check_translation_encoding():
    offenders = []
    pattern = re.compile("|".join(MOJIBAKE_PATTERNS))
    paths = sorted(Path("src/qt/locale").glob("*.ts"))
    paths.append(Path("src/qt/nitostrings.cpp"))
    for suffix in ("*.cpp", "*.h", "*.ui"):
        paths.extend(Path("src/qt").glob(suffix))
        paths.extend(Path("src/qt/forms").glob(suffix))
        paths.extend(Path("src/wallet").glob(suffix))
        paths.extend(Path("src/wallet/rpc").glob(suffix))
        paths.extend(Path("src/interfaces").glob(suffix))
    for path in paths:
        text = path.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            if pattern.search(line):
                offenders.append(f"{path}:{line_no}: {line.strip()}")
                break
    if offenders:
        print("Qt translation files contain likely mojibake/double-encoded UTF-8:")
        print("\n".join(offenders))
        sys.exit(1)


def check_v4_translation_guards():
    offenders = []
    mojibake_pattern = re.compile("|".join(MOJIBAKE_PATTERNS))
    for path in sorted(Path("src/qt/locale").glob("*.ts")):
        text = path.read_text(encoding="utf-8")
        base_locale = locale_base(path)
        for source in FORBIDDEN_TRANSLATION_SOURCES:
            if f"<source>{xml_escape_source(source)}</source>" in text:
                offenders.append(f"{path}: forbidden corrupted source: {source}")
        for source in V4_TRANSLATION_GUARDS:
            escaped_source = xml_escape_source(source)
            match = re.search(
                r"<source>"
                + re.escape(escaped_source)
                + r"</source>(?:(?!</message>).)*?<translation([^>]*)>(.*?)</translation>",
                text,
                re.DOTALL,
            )
            if not match:
                if path.name in TOP_TRANSLATION_FILES:
                    offenders.append(f"{path}: missing guarded v4 source: {source}")
                continue
            attrs = match.group(1)
            translation = match.group(2).strip()
            if not translation or "\ufffd" in translation or mojibake_pattern.search(translation):
                offenders.append(f"{path}: invalid guarded v4 translation for: {source}")
            if path.name in TOP_TRANSLATION_FILES and base_locale != "en" and has_placeholder_corruption(translation):
                offenders.append(f"{path}: guarded v4 translation contains ASCII '?' replacement characters: {source}")
            if path.name in TOP_TRANSLATION_FILES and "unfinished" in attrs:
                offenders.append(f"{path}: guarded v4 translation is still marked unfinished: {source}")
            if (
                source in TOP_MUST_TRANSLATE_GUARDS
                and path.name in TOP_TRANSLATION_FILES
                and base_locale != "en"
                and html.unescape(translation) == source
            ):
                offenders.append(f"{path}: untranslated guarded v4 source for locale {base_locale}: {source}")
        if path.name in TOP_TRANSLATION_FILES:
            for source in VISIBLE_SYNC_TRANSLATION_GUARDS:
                escaped_source = xml_escape_source(source)
                match = re.search(
                    r"<source>"
                    + re.escape(escaped_source)
                    + r"</source>(?:(?!</message>).)*?<translation([^>]*)>(.*?)</translation>",
                    text,
                    re.DOTALL,
                )
                if not match:
                    continue
                attrs = match.group(1)
                translation = match.group(2).strip()
                if not translation or "\ufffd" in translation or mojibake_pattern.search(translation):
                    offenders.append(f"{path}: invalid visible sync translation for: {source}")
                if "unfinished" in attrs:
                    offenders.append(f"{path}: visible sync translation is still marked unfinished: {source}")
                if base_locale != "en" and has_placeholder_corruption(translation):
                    offenders.append(f"{path}: visible sync translation contains ASCII '?' replacement characters: {source}")
                if base_locale != "en" and html.unescape(translation) == source:
                    offenders.append(f"{path}: untranslated visible sync source for locale {base_locale}: {source}")
    if offenders:
        print("Qt v4 translations are incomplete or contain placeholder corruption:")
        print("\n".join(offenders))
        sys.exit(1)


def check_unfinished_translations_have_no_text():
    offenders = []
    for path in sorted(Path("src/qt/locale").glob("*.ts")):
        tree = ET.parse(path)
        for context in tree.getroot().findall("context"):
            context_name = context.findtext("name", default="")
            for message in context.findall("message"):
                translation = message.find("translation")
                if translation is None or translation.get("type") != "unfinished":
                    continue
                translated_text = "".join(translation.itertext()).strip()
                if translated_text:
                    source = html.unescape(message.findtext("source", default=""))
                    offenders.append(
                        f"{path}: non-empty translation is still marked unfinished in {context_name}: {source}"
                    )
    if offenders:
        print("Qt translation files contain usable translations still marked unfinished:")
        print("\n".join(offenders))
        sys.exit(1)


def private_send_errors(path, root):
    """Check the same context and source pairs used by tr() and the core translator."""
    messages = {
        (context.findtext("name"), message.findtext("source")): message.find("translation")
        for context in root.findall("context")
        if context.findtext("name") in PRIVATE_SEND_MESSAGES or context.findtext("name") == "AskPassphraseDialog"
        for message in context.findall("message")
        if not message.findtext("comment")
    }
    must_translate = path.name in TOP_TRANSLATION_FILES and locale_base(path) != "en"
    # Require the entire signing and unlock sequence even in otherwise partial
    # catalogs. Greenlandic still uses the source text pending native review.
    localized_signing = locale_base(path) not in {"en", "kl"}
    checks = PRIVATE_SEND_MESSAGES.copy()
    if localized_signing:
        checks["AskPassphraseDialog"] = {
            "Enter passphrase",
            "Show passphrase",
            "Unlock wallet",
            "Wallet unlock failed",
            "This operation needs your wallet passphrase to unlock the wallet.",
            "The passphrase entered for the wallet decryption was incorrect.",
        }
    for context, sources in checks.items():
        for source in sorted(sources):
            entry = messages.get((context, source))
            label = f"{path}: {context}: {source}"
            if entry is None or entry.get("type") or not (entry.text or "").strip():
                yield f"{label}: missing or inactive translation"
                continue
            translated = entry.text.strip()
            signing_prompt = localized_signing and (
                context == "AskPassphraseDialog" or (
                    context == "SendCoinsDialog" and source not in {
                        "Inputs…",
                        "Select at most %1 confirmed private notes.",
                        "Reduce the number of private recipients.", "Preparing private transaction…",
                    }
                )
            )
            if (must_translate or signing_prompt) and (translated == source or has_placeholder_corruption(translated)):
                yield f"{label}: untranslated or corrupted text"
            if sorted(re.findall(r"%(?:[1-9]\d*|s)", source)) != sorted(re.findall(r"%(?:[1-9]\d*|s)", translated)):
                yield f"{label}: changed Qt placeholders"


def dialog_translation_errors(path, root):
    """Qt looks up standard button labels in its own contexts, even in Nito dialogs."""
    required = {
        "QPlatformTheme": {"OK", "Cancel", "Close", "&Yes", "&No", "Reset", "Abort"},
        "QMessageBox": {"Show Details...", "Hide Details..."},
        "OptionsDialog": {"Cancel", "&Cancel", "&OK"},
        "PSBTOperationsDialog": {"Close"},
        "RPCConsole": {"&Reset", "Yes", "No"},
        "SendCoinsDialog": {"Cancel"},
        "SendConfirmationDialog": {"Send", "Create Unsigned", "Cancel", "Show Details...", "Hide Details..."},
        "WalletView": {"Cancel"},
        "CreateWalletActivity": {"More than one external signer found. Please connect only one at a time."},
        "RestoreWalletActivity": {"Wallet restored successfully."},
    }
    if path.name in TOP_TRANSLATION_FILES:
        for context in ("CreateWalletActivity", "RestoreWalletActivity"):
            required[context].update({"Restore Wallet", "Restore wallet failed", "Restore wallet warning"})
        required["CreateWalletActivity"].update({
            "Restoring available funds for Wallet <b>%1</b> from recovery phrase...",
            "Restoring Wallet <b>%1</b> from backup file...",
        })
        required["RestoreWalletActivity"].update({"Restoring Wallet <b>%1</b>…", "Restore wallet message"})
    if locale_base(path) == "de":
        required["NitoGUI"] = {"&Overview"}
    messages = {
        (context.findtext("name"), message.findtext("source")): message.find("translation")
        for context in root.findall("context") if context.findtext("name") in required
        for message in context.findall("message") if not message.findtext("comment")
    }
    for context, sources in required.items():
        for source in sorted(sources):
            entry = messages.get((context, source))
            label = f"{path}: {context}: {source}"
            if entry is None or entry.get("type") or not (entry.text or "").strip():
                yield f"{label}: missing or inactive translation"
            elif source == "&Overview" and entry.text.replace("&", "") != "Übersicht":
                yield f"{label}: expected Übersicht with an umlaut"
            elif "<b>%1</b>" in source and entry.text.count("<b>%1</b>") != 1:
                yield f"{label}: missing or repeated wallet name"
            elif (locale_base(path) != "en" and entry.text.strip() == source
                  and source not in {"OK", "&OK", "No", "&No", "&Reset"}):
                yield f"{label}: untranslated dialog text"


def check_translation_resources(paths):
    """Keep the language menu and the set of checked TS catalogs in sync."""
    manifest = ET.parse("src/qt/nito_locale.qrc")
    resources = manifest.findall("./qresource[@prefix='/translations']/file")
    actual = sorted((item.get("alias", ""), item.text) for item in resources)
    expected = sorted((p.stem[5:], f"locale/{p.stem}.qm") for p in paths)
    if not expected or actual != expected:
        sys.exit("Qt translation aliases do not match src/qt/locale/nito_*.ts")


def catalog_errors(path, root, active, live=None):
    """Check the exact lookup key and every plural form, including regional variants."""
    required = {
        "OptionsDialog": (
            "Check GitHub for updates at startup",
            "GitHub will see your IP address. Checks run at most once a day.",
        ),
        "NitoGUI": (
            "Nito Core update available", "Nito Core %1 is available. You are using %2.",
            "View release", "Remind me later", "Skip this version",
        ),
        "OpenURIDialog": ("Open Nito URI",),
        "TransactionDesc": ("Output index (vout)",),
        "OverviewPage": (
            "Spendable balance held in transparent UTXOs",
            "Spendable balance held in private notes",
        ),
        "PSBTOperationsDialog": (
            "Warning: This private PSBT contains sensitive transaction details. Copy or save it only to a trusted destination.",
            "Sends %1 privately to %2", "private change", "Private signing intent is malformed.",
        ),
    }
    mandatory = {(ctx, text, "") for ctx, texts in required.items() for text in texts}
    # The English catalog also contains daemon/CLI messages collected by
    # extract_strings_qt.py. Only these two core messages originate in Qt.
    remaining = mandatory | (live if live is not None else {
        key for key in active
        if key[0] != "nito-core" or key[1] in {
            "The transaction amount is too small to pay the fee", "Wallet is locked.",
        }
    })
    placeholders = re.compile(r"%(?:[1-9]\d*|n)|</?(?:b|i|br|span|a|strong|em|tt|code|p)\b[^>]*>")
    for context in root.findall("context"):
        name = context.findtext("name")
        for message in context.findall("message"):
            source = message.findtext("source", "")
            key = (name, source, message.findtext("comment", ""))
            if key not in active and key not in remaining:
                continue
            entry = message.find("translation")
            if entry is None or entry.get("type"):
                continue
            forms = entry.findall("numerusform")
            texts = [(form.text or "").strip() for form in forms or [entry]]
            if not all(texts) or bool(forms) != (message.get("numerus") == "yes") or bool(forms) != ("%n" in source):
                yield f"{path}: {name}: empty or malformed translation for {source}"
            check_identity = key in mandatory or (live is not None and key in live and len(source) > 25)
            if locale_base(path) != "en" and check_identity and all(t == source.strip() for t in texts):
                yield f"{path}: {name}: untranslated required message: {source}"
            if key in remaining and any(re.search(
                r"bitcoin|биткоин|비트코인|比特[币幣]|बिटकॉइन|بیتکوین|விக்கிபீடியா|பிட்காயின்|బిట్\u200c?కాయిన్",
                t, re.IGNORECASE,
            ) for t in texts):
                yield f"{path}: {name}: wrong network name for {source}"
            if key in remaining:
                for token in ("-nosettings", "BIP39", "BIP21", "BIP70", "wallet.dat", "Bech32x", "SOCKS5"):
                    if token in source and any(token.lower() not in t.replace("&", "").lower() for t in texts):
                        yield f"{path}: {name}: missing {token} in {source}"
                if any("♦" in t or re.search(r"(?<![%\d])([1-9])%\1(?!\d)", t) for t in texts):
                    yield f"{path}: {name}: stray marker in {source}"
            if source == "Output index (vout)" and any("vout" not in t or "?" in t for t in texts):
                yield f"{path}: {name}: corrupted output index"
            if source == "%1 (%2 blocks)" and any("github.com" in t.lower() for t in texts):
                yield f"{path}: {name}: unexpected URL in block count"
            if "?" not in source and any("??" in t or re.search(r"\w\?\w", t) for t in texts):
                yield f"{path}: {name}: possible character replacement in {source}"
            expected = sorted(placeholders.findall(source))
            if any(sorted(placeholders.findall(value)) != expected for value in texts):
                yield f"{path}: {name}: changed placeholders or markup for {source}"
            remaining.discard(key)
    for name, source, _ in sorted(remaining):
        yield f"{path}: {name}: missing required translation: {source}"


def check_translation_messages(live=None):
    offenders = []
    paths = sorted(Path("src/qt/locale").glob("nito_*.ts"))
    check_translation_resources(paths)
    english = ET.parse("src/qt/locale/nito_en.ts")
    active = {
        (context.findtext("name"), message.findtext("source"), message.findtext("comment", ""))
        for context in english.findall("context")
        for message in context.findall("message")
        if message.find("translation") is not None and not message.find("translation").get("type")
    }
    for path in paths:
        tree = ET.parse(path)
        offenders.extend(catalog_errors(path, tree.getroot(), active, live))
        offenders.extend(private_send_errors(path, tree.getroot()))
        offenders.extend(dialog_translation_errors(path, tree.getroot()))
        for context in tree.getroot().findall("context"):
            context_name = context.findtext("name", default="")
            seen = {}
            for message in context.findall("message"):
                source = html.unescape(message.findtext("source", default=""))
                comment = html.unescape(message.findtext("comment", default=""))
                key = (source, comment)
                seen[key] = seen.get(key, 0) + 1
            for (source, _comment), count in seen.items():
                if count > 1:
                    offenders.append(
                        f"{path}: duplicate source in context {context_name}: {source}"
                    )
    if offenders:
        print("Qt translation files contain duplicate or invalid messages:")
        print("\n".join(offenders))
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qt-source-ts", type=Path, help="Fresh lupdate output for the GUI, excluding nitostrings.cpp")
    args = parser.parse_args()
    live = None
    if args.qt_source_ts:
        live = {
            (context.findtext("name"), message.findtext("source"), message.findtext("comment", ""))
            for context in ET.parse(args.qt_source_ts).findall("context")
            for message in context.findall("message")
        }
        if not live:
            parser.error("The Qt source catalog is empty")
    check_translation_encoding()
    check_v4_translation_guards()
    check_unfinished_translations_have_no_text()
    check_translation_messages(live)

    tr_strings = subprocess.run(['git', 'grep', '-e', 'tr("[[:space:]]', '--', 'src/qt'], stdout=subprocess.PIPE, text=True).stdout

    if tr_strings.strip():
        print("Avoid leading whitespaces in:")
        print(tr_strings)
        sys.exit(1)


if __name__ == "__main__":
    main()
