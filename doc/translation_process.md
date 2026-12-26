# Translation Process

Nito Core supports multiple Qt interface translations. Translation files live
under `src/qt/locale/`.

## Developer Workflow

Do not edit compiled `.qm` files directly. When source strings change, update
the English translation source and regenerate translation files through the
project tooling.

```bash
cd src
make translate
```

Use `tr()` for Qt strings:

```cpp
QToolBar* toolbar = addToolBar(tr("Tabs toolbar"));
```

For general code changes, avoid committing translation churn unless the change
intentionally updates user-facing strings. Translation refreshes should be
grouped into dedicated commits when possible.

## Source File Naming

Translation source files use one of these forms:

- `nito_xx.ts`
- `nito_xx_YY.ts`

The English source file is `src/qt/locale/nito_en.ts`.

Compiled translation resources use `.qm` files and are listed in
`src/qt/nito_locale.qrc`.

## Checking the shipped languages

Run `python3 test/lint/lint-qt-translation.py` from the repository root.
The resource list must match every catalog, including language variants.
Qt looks up a string by context, source text and disambiguation. A label in
another dialog cannot supply a missing translation. Standard buttons use
Qt's own contexts, including `QPlatformTheme` and `QMessageBox`.

For a release, also check a fresh extraction of the GUI sources. Use Qt 6
`lupdate` in a POSIX shell at the repository root. Start with a new file to
avoid counting stale entries from an earlier release.

```bash
workdir=$(mktemp -d)
git ls-files 'src/qt/*' | grep -E '^src/qt/([^/]+\.(cpp|mm|h)|forms/[^/]+\.ui)$' \
    | grep -v '/nitostrings.cpp$' > "$workdir/sources"
lupdate -no-obsolete -I src -locations none @"$workdir/sources" -ts "$workdir/live.ts"
python3 test/lint/lint-qt-translation.py --qt-source-ts "$workdir/live.ts"
```

This checks every shipped catalog against the same GUI keys, including
the default English catalog. The generated daemon and CLI string catalog
in `nitostrings.cpp` has a separate scope. In 4.2.1 the GUI extraction
contains 1,109 keys across 123 catalogs, including regional variants.

Rebuild the catalogs and run the Qt application tests after a change. Check
the translated controls, version numbers and keyboard actions in the actual
dialogs. Review both text directions and any longer regional wording.
The update check tests use local responses and never contact GitHub.

The 4.2.1 refresh uses existing Nito translations, matching strings adapted
from the MIT-licensed Bitcoin Core translation catalogs through v30.0
(see [COPYING](../COPYING)), and manually written and machine-assisted
translations. Offline translation and screening used MADLAD-400, M2M100 and
LaBSE. These models are not part of Nito Core or its build.

Structural checks cannot certify meaning. Native speakers should review
wallet recovery, payment amounts, signing, encryption and privacy warnings
in context. Leave an uncertain translation unset so Qt can fall back to
the base language or English. Never copy a sentence into the translation
just to mark a catalog as complete.

## Plurals

When a new pluralized string is added:

1. Open `nito_en.ts` in Qt Linguist.
2. Search for `%n`.
3. Fill both singular and plural English forms.
4. Mark each entry as done.
5. Save the file and rebuild translations.

## External Translation Service

If an external translation platform is configured for a release cycle, its
project URL and sync procedure should be documented in that release branch.
Do not leave stale platform links in the public documentation.
