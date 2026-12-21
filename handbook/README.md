# Directory

A small wiki served at `/directory/`. Pages are written in Markdown and are
committed sealed (AES-256-GCM, key from PBKDF2-SHA256). The plain text never
goes into this repository. This folder keeps its old name, `handbook/`; only
the served address changed.

You need Node 22 or later and the handbook key. The key is the full
passphrase, written as `CODE / ANSWER`: the two parts with a `/` between
them. The tools stop if the `/` is missing. Within each part, spacing, case
and punctuation do not matter. Writers get it from the editor. It is never
written down in this repository. The tools read it from the `HB_KEY`
environment variable, or ask for it when run in a terminal.

## Set up

    cd handbook
    npm ci

## Edit

    npm run open                      # unseal pages and images into draft/
    npm run new -- my-page "My page"  # start a page: draft/my-page.md
    npm run preview                   # http://localhost:8765/directory/
    npm run seal                      # seal draft/ back into pages/ and assets/
    npm run check                     # the same checks the build runs

Edit the files in `draft/`. Reload the browser to see a change. Images go in
`draft/assets/` and are written in a page as `![caption](assets/name.png)`.
`draft/handbook.yml` holds three lines: `name:`, `letterhead:` and `question:`
(the line the prompt asks after a correct code). The build stops without a question.

`seal` rewrites only the files whose text changed and removes the sealed copy
of anything deleted from `draft/`. Commit what it changed under `pages/` and
`assets/`. `draft/` is ignored by git; `check` fails if a draft, a plain
`.md` or an unsealed image is ever staged.

## Parts and sections

The left-hand list has two levels. A page's `part:` line puts it under a
top-level heading, and `section:` groups it inside that part. The existing
pages carry `part: Handbook`. To start another part of the directory, give
its pages a different `part:`; nothing else needs setting up. Parts are
ordered by their lowest `order:` number, then sections the same way. A page
with no `part:` sits at the top level under its section alone.

`npm run open` will not overwrite a draft you have edited. Add `-- --force`
to take the sealed version instead.

## Publish

1. Branch, edit, `npm run seal`, `npm run check`, commit, push, open a pull request to `main`.
2. The "Pages" workflow builds the site on the pull request. A red check means the build or `check` failed; the log says which page.
3. Merging to `main` builds again and deploys.

The workflow reads the same `CODE / ANSWER` passphrase from the repository secret `HANDBOOK_KEY`
(Settings, Secrets and variables, Actions). Pages must be set to deploy from
GitHub Actions (Settings, Pages, Source).

## Changing the key

    HB_KEY="OLD CODE / OLD ANSWER" HB_KEY_NEW="NEW CODE / NEW ANSWER" npm run rekey

Then update the `HANDBOOK_KEY` secret before merging. Leave the variables out
to be asked for the keys instead, which keeps them out of shell history.

## What is public

File names under `pages/` and `assets/`, the number of files and their
sizes can be read by anyone. Keep page names plain. Do not paste page text
into commit messages, pull requests or issues.

## Files

    pages/     sealed pages (*.md.enc)
    assets/    sealed images (*.enc)
    draft/     your working copy, never committed
    tools/     hb.mjs, the command line tool
    viewer/    the page shell copied to /directory/
