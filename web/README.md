# kcoap.dev

The website at https://kcoap.dev: plain HTML, CSS and a little JavaScript, served by a Cloudflare Worker
named `kcoap` that has static assets only. There is no npm package, no framework and no build step:
Cloudflare uploads `web/public` as it is.

## Structure

```
web/
├── README.md            this file
├── TEMPLATE.md          the head, header and footer every page copies, the rules, the components
├── wrangler.jsonc       the Worker: name, compatibility date, static assets settings
└── public/              everything that is served
    ├── index.html       /           home
    ├── start/           /start/     getting started, and one guide per platform:
    │   ├── jvm/  android/  apple/  linux/  browser/  node/
    ├── features/        /features/  the features in depth, protocol support, interop
    ├── releases/        /releases/  status, release freeze, versioning, the GitHub releases
    ├── sponsors/        /sponsors/  the sponsorship placeholder (linked from FUNDING.yml and SPONSORS.md)
    ├── 404.html         served for any path without a file, with status 404
    ├── _headers         security and cache headers (read by Cloudflare, not served)
    ├── robots.txt, sitemap.xml, favicon.ico, apple-touch-icon.png
    └── assets/
        ├── site.css     the design system every page links: tokens (light and dark), base, layout,
        │                header, footer, and the components /features/ uses too
        ├── figures.css  figures and diagrams: /, /features/, /releases/, 404
        ├── components.css  steps, meter, tabs, platform links, fact tiles, release feed: the other pages
        ├── guide.css    the guide layout: /start/ and its guides
        ├── home.css     the home page's sections: /
        ├── site.js      theme toggle, mobile menu, copy buttons, tabs, scroll regions
        ├── releases.js  /releases/ only: the latest releases from the GitHub API
        └── kcoap-logo.svg, og-image.png
```

Every page is a directory with an `index.html`, served with a trailing slash. Each page carries its own
copy of the head, header and footer; [TEMPLATE.md](TEMPLATE.md) has them, the rules every page follows
(no inline CSS or JavaScript, one `h1`, repository links with one fixed prefix), which stylesheets each kind
of page links, and every component class.

## Preview and check

```bash
# then open http://127.0.0.1:8080/; --bind keeps the preview off the local network
python3 -m http.server --bind 127.0.0.1 -d web/public 8080
scripts/check-site
```

The local server does not apply `_headers` and answers unknown paths with its own 404 page; Cloudflare
serves `404.html` instead. `scripts/check-site` (Python 3, standard library only) runs in CI in the
"Website" workflow (`.github/workflows/website.yml`), which runs only when `web/`, the script or the
workflow changes. It is not a job of `ci.yml`, because `release.yml` reuses `ci.yml` as its test step and a
website fault should not hold back a release of the library. Its docstring lists every check; in short it
fails on:

- broken internal links and `#anchors`, links that Cloudflare would redirect (`.html`, `/index`), relative
  links on `404.html`, and a page that is not an `index.html` in its directory;
- a page without its title, description, canonical URL, Open Graph and Twitter tags (the image an absolute
  kcoap.dev URL of a PNG of the stated size), `lang` or exactly one `h1`; an image without `alt`;
- anything the Content-Security-Policy would block or that sends the reader elsewhere: inline scripts,
  `<style>`, `style` and `on*` attributes, `javascript:` URLs, meta refresh, `<base>`, `<form>`, `ping`;
- a resource from anywhere but the site itself, in HTML, CSS (`url()`, `image-set()`, `@import`), JavaScript
  (github.com only in `releases.js`, network calls only there) and SVG files;
- a `<pre>` without `tabindex="0"`, a code line over 80 characters (one-line TOML tables aside), and a
  check-list item or meter block without its state in text;
- a page over 150 KB with every stylesheet, script and image it loads, the tab icon included
  ([Page weight](#page-weight)); it prints every page's weight and gzip size either way;
- a class in a page, or set by `site.js` or `releases.js`, that no stylesheet the page links names; a class
  a stylesheet names that no page linking it uses (dead CSS); a page that links a sheet it uses nothing
  from, or links the sheets in another order than `site.css`'s header gives;
- `_headers` beyond Cloudflare's limits, with a splat inside a path, without the security headers or with any
  other CSP, or giving one path the same header twice; a `robots.txt` that keeps crawlers out; a sitemap that
  does not match the pages.

## Page weight

Each page, with every stylesheet, script and image it loads, each file counted once, stays within 150 KB
(150 × 1024 bytes) before compression. That includes the tab icon: a browser that does not take the SVG logo
for its tab fetches `favicon.ico` (4.4 KB) on a first visit, so both count, the logo once, as the header's
`<img>` loads it too. Only `apple-touch-icon.png` is left out: a browser fetches it for a home screen or a
bookmark, not to show a page. `scripts/check-site` fails on a page over the limit and prints every page's
weight and its gzip size, so the numbers show in CI and in the Cloudflare build log.

The budget counts the stylesheets and scripts, not only the HTML and its images, because a first visit
downloads all of them before the page looks and works as it should: a stylesheet that every page links is
part of every page's weight. It is not about hosting limits. Cloudflare compresses text, and gzip brings the
heaviest page, `/features/`, to about 34 KB plus the favicon, whose PNG images are compressed already. It is
about discipline and headroom: hand-written pages grow a little with every change, and a fixed budget shows
each addition before they add up. `/features/` and `/` are close to the limit, so what is added there takes
the place of something: a detail that the documents have already, or one that a visitor can miss.

So the styles are split by the pages that use them, and each page links only the sheets it uses:

| Sheet | Holds | Linked by |
|---|---|---|
| `site.css` | tokens, base, icons, layout, header, footer; buttons, badges, cards, callouts, tables, facts, checks, code, the `/features/` sections | every page |
| `figures.css` | figures and diagrams, the 404 page | `/`, `/features/`, `/releases/`, 404 |
| `components.css` | steps, the release meter, tabs, platform links, the status card, fact tiles, the release feed | every page but `/features/` and 404 |
| `guide.css` | the guide layout: contents list, long-form text, questions and answers, pager, matrix | `/start/` and its guides |
| `home.css` | the home page's sections | `/` |

`/features/` sets the shape: it has the most HTML (93 KB, 32 KB of it the inline SVG of seven diagrams and the
icons), so `site.css` holds what it needs, and the components it does not use, a few small ones aside, sit in
the sheets it does not link. The line icons take their stroke from the `icon` class instead of five attributes
each ([TEMPLATE.md](TEMPLATE.md#icons)), which saves about 3 KB on `/features/` and 4 KB on `/`. On 31 December
2026, the favicon included, `/features/` weighs 149 KB, `/` 145 KB and the guides 84 to 97 KB. The split itself
took 24 KB off `/features/` and 14 KB off the guides.

Pages link the sheets in a fixed order, `site.css` first ([TEMPLATE.md](TEMPLATE.md#1-the-head)); each sheet
keeps its rules in the order they had when `site.css` was the only stylesheet, so the markup the pages have
today gets the same cascade as before. Only that markup: between two rules of equal specificity the one in the
later sheet wins, some such pairs changed order with the split, and a page that nests components from two
sheets in a new way, such as a `.steps` list in a `.checks` item, can get the other rule (examples in
[TEMPLATE.md](TEMPLATE.md#1-the-head)). Before moving a rule to another sheet, check what it competes with.
`scripts/check-site` checks the order, that every class a page uses is in a sheet it links, and that no sheet
names a class none of its pages uses; it does not check the cascade.

## Cloudflare settings

The Worker `kcoap` is connected to the GitHub repository with Workers Builds (Workers & Pages → kcoap →
Settings → Builds):

| Setting | Value |
|---|---|
| Git repository | `adihack/kcoap` |
| Git branch (production) | `main` |
| Root directory | `web` |
| Build command | `python3 ../scripts/check-site` (it builds nothing; a failed check stops the deploy) |
| Deploy command | `npx wrangler deploy`; pinned: `npx wrangler@4.152.0 deploy` (below) |
| Preview command (every branch but `main`) | `npx wrangler preview`; pinned: `npx wrangler@4.152.0 preview` |
| Domain for previews (Domains → Add domain, enabled for *Preview*) | `rc.kcoap.dev` |
| Build watch paths (optional) | include `web/*`, so only changes to the site start a build |

**Wrangler's version.** There is no `package.json`, so a bare `npx wrangler` installs whatever Wrangler is
newest on every build (Workers Builds sets `CI=true`, and npx then installs without asking), and a new
major could change how the site deploys without a change in the repository. The pinned forms in the
table fix 4.152.0, published on 22 October 2026; with them, raise the version on purpose, after reading
Wrangler's changelog. Which form to use is the owner's choice; the site's brief named the unpinned one.

**Watch paths.** Cloudflare's documentation does not say whether `web/*` matches nested files or whether it
is read from the repository root or from the root directory. After setting it, push a change to a nested
file such as `web/public/start/jvm/index.html` and check that a build starts; if none does, use `*`.

**What deploys.** Workers Builds deploys every push to the production branch, and it does not wait for
the GitHub "Website" check. The build command therefore runs the same check first:
`python3 ../scripts/check-site` (the build clones the whole repository, the root directory is `web`, and the
build image has Python, 3.14 by default). It builds nothing, so the site keeps no build step, but a commit
that fails the check is not deployed and the build shows the check's errors. Run the script before pushing a
change to `web/` anyway. A ruleset on `main` also requires the "Website" check, beside the DCO check and
the eight CI checks, so a change that fails it cannot merge either.

The Worker's name in the dashboard must stay `kcoap`, the `name` in `wrangler.jsonc`, or the build fails.

**Previews.** Every push to another branch runs the build command and then the *Preview command*,
`npx wrangler preview`, which puts that branch's site at an address of its own under `rc.kcoap.dev`. It never
touches production. It needs the `previews` block in `wrangler.jsonc`, which may be empty: without it every
such build failed until 25 December 2026. Cloudflare keeps a wildcard DNS record and a certificate for
`*.rc.kcoap.dev`; `rc.kcoap.dev` itself answers nothing. The previews are public. `_headers` sends them
`X-Robots-Tag: noindex`, which Cloudflare adds by itself only on `workers.dev`, and `scripts/check-site` fails
when a rule would send that header to kcoap.dev. To close them to others, use Cloudflare Access. To have
none, clear *Enable Preview Builds* (Settings → Build → Branch control).

`wrangler.jsonc` sets `name`, `compatibility_date`, `workers_dev`, `preview_urls`, `previews` and `assets`
(`directory`, `not_found_handling`, `html_handling`). It has no `main`, because the Worker serves assets
only, and no `routes`: the custom domain is attached in the dashboard (Settings → Domains & Routes), which
is what Cloudflare's documentation describes for routes managed in the dashboard ("remove the `route` and
`routes` keys from your config file and add `workers_dev = false`"). Without `routes`, `workers_dev` would
default to true and the site would also answer on the account's `workers.dev` subdomain, so it is set to
`false`; Wrangler then logs that the Worker has no deploy targets of its own, and kcoap.dev keeps serving
the new version. `"preview_urls": false` also turns off the version and preview URLs on `workers.dev`; left
out, Wrangler would keep whatever the Worker had. Both apply on every deploy, so the dashboard cannot turn
them back on for long. The previews' own domain is a separate setting and stays on.

**www.kcoap.dev** redirects to kcoap.dev with a zone rule; the Worker never sees it. In the dashboard
(kcoap.dev → Rules → Overview → Create rule → Redirect Rule): match the wildcard pattern
`https://www.kcoap.dev/*`, target URL `https://kcoap.dev/${1}`, status code 301, preserve the query string.
The rule needs a proxied DNS record for `www`, which has no server behind it: under DNS → Records, type `A`,
name `www`, IPv4 address `192.0.2.1`, proxied, as in Cloudflare's guide to redirecting www. That address is
reserved for documentation (RFC 5737) and is never reached: because the record is proxied, visitors only
ever talk to Cloudflare, which answers with the redirect.

The pattern matches HTTPS only. A browser sends nothing else to a `.dev` name, since the whole `.dev`
domain is on the HSTS preload list, but other clients do: without more, `http://www.kcoap.dev/` would go to
the placeholder and end in a 522 after about 20 seconds, and `http://kcoap.dev/` would serve the site
unencrypted. **Always Use HTTPS** is therefore on for the zone (SSL/TLS → Edge Certificates): every `http://`
request gets a 301 to `https://` first, so `http://www.kcoap.dev/x?y` reaches `https://kcoap.dev/x?y` in two
redirects. All of this was set and checked on 6 November 2026.

**DNS.** The custom domain needs no DNS record of your own, TXT or otherwise: on a zone that Cloudflare
hosts, attaching a Custom Domain creates the DNS record and the certificate. The only TXT record the
project needs on kcoap.dev is the one through which the Central Portal verified the `dev.kcoap` namespace
on 6 November 2026 ([releasing](../docs/releasing.md#verifying-the-devkcoap-namespace)); keep it. It is
unrelated to the website, and neither gets in the way of the other.

### Behaviour that follows from the settings

- `html_handling: "auto-trailing-slash"`: `/start/` serves `start/index.html`, and `/start` redirects
  there with a 307. The repository links `https://kcoap.dev/sponsors` without a slash (README, SUPPORT.md,
  SPONSORS.md, FUNDING.yml, the issue template configuration), which therefore lands on `/sponsors/`;
  check it once after the first deploy.
- `not_found_handling: "404-page"`: a path with no file gets the nearest `404.html` up the tree, here
  always `/404.html`, with status 404. Its links are absolute, so it works at any depth.
- `_headers` sets the Content-Security-Policy and the other security headers on every path, and a
  one-day cache on each image by its exact path. A header that two rules both set would be sent once with
  the values joined by a comma, so no path matches two rules that set the same header, and no rule has a
  splat inside the path, which the documentation does not describe; `scripts/check-site` checks both. The
  comment at the top of `_headers` says why one CSP covers every page.
- Cache: the pages, the stylesheets and the scripts keep Cloudflare's default
  `Cache-Control: public, max-age=0, must-revalidate` with an ETag, since they keep their names between
  deploys and must match; the images may be cached for a day.
- Zone features that rewrite HTML at the edge would change what `scripts/check-site` checked. Email
  Address Obfuscation is on by default for a new zone; the two e-mail links sit between
  `<!--email_off-->` comments, and the feature can be turned off (Scrape Shield). Keep Bot Fight Mode, the
  JavaScript detections and Web Analytics' automatic setup off: each injects a script that the CSP refuses.

### After the first deploy

Check these once, and after a change to `_headers` or the zone's settings:

```bash
curl -sI https://kcoap.dev/sponsors          # 307 to /sponsors/
curl -sI https://kcoap.dev/no/such/page/     # 404, with the Content-Security-Policy and the other headers
curl -sI https://kcoap.dev/assets/site.css   # Cache-Control: public, max-age=0, must-revalidate
curl -sI https://kcoap.dev/assets/og-image.png   # Cache-Control: public, max-age=86400
curl -s https://kcoap.dev/sponsors/ | grep -c cdn-cgi   # 0: nothing injected
curl -sI http://kcoap.dev/start/             # 301 to https://kcoap.dev/start/ (Always Use HTTPS)
curl -sI 'https://www.kcoap.dev/start/?x=1'  # 301 to https://kcoap.dev/start/?x=1
curl -sL -o /dev/null -w '%{url_effective} %{http_code}\n' http://www.kcoap.dev/   # https://kcoap.dev/ 200
```

Then open `/` and `/releases/` in Chrome and Safari with the developer tools' console open: no
Content-Security-Policy violation, and the releases feed answers. The pages were checked in Firefox and
Chromium only.

### The documentation behind each setting

Read on 6 November 2026:

- Static assets, binding and keys: https://developers.cloudflare.com/workers/static-assets/binding/
- `not_found_handling: "404-page"`, `html_handling`, and assets-only Workers without `main`:
  https://developers.cloudflare.com/workers/static-assets/routing/static-site-generation/
- What `auto-trailing-slash` serves and redirects (307):
  https://developers.cloudflare.com/workers/static-assets/routing/advanced/html-handling/
- `_headers`: syntax, splats, joined values, `!` to remove, 100 rules, 2,000 characters a line, and the
  default `Cache-Control` and `ETag`: https://developers.cloudflare.com/workers/static-assets/headers/
- Wrangler configuration (`name`, `compatibility_date`, `assets` and its allowed values, `main` optional
  for assets-only Workers, `workers_dev` and its default, `preview_urls`, routes managed in the dashboard):
  https://developers.cloudflare.com/workers/wrangler/configuration/
- The build image and its Python version: https://developers.cloudflare.com/workers/ci-cd/builds/build-image/
- The www redirect (wildcard pattern, `${1}`, 301, query string kept; HTTPS only) and its placeholder
  record (`A` `www` `192.0.2.1`, proxied): https://developers.cloudflare.com/pages/how-to/www-redirect/,
  https://developers.cloudflare.com/rules/url-forwarding/examples/redirect-www-to-root/ and
  https://developers.cloudflare.com/rules/url-forwarding/single-redirects/create-dashboard/
- Workers Builds, and the Worker name that must match: https://developers.cloudflare.com/workers/ci-cd/builds/
- Build settings (root directory, build command, deploy command, preview command):
  https://developers.cloudflare.com/workers/ci-cd/builds/configuration/
- Production branch and builds for other branches:
  https://developers.cloudflare.com/workers/ci-cd/builds/build-branches/
- Previews, the `previews` block, their domain, and who can see them:
  https://developers.cloudflare.com/workers/previews/configuration/,
  https://developers.cloudflare.com/workers/previews/custom-domains/ and
  https://developers.cloudflare.com/workers/previews/
- Build watch paths: https://developers.cloudflare.com/workers/ci-cd/builds/build-watch-paths/
- Custom Domains, DNS records and certificates, and why `www` needs a redirect rule and a proxied placeholder
  record: https://developers.cloudflare.com/workers/configuration/routing/custom-domains/

## After pull request #1 merged

Pull request #1 brought `feat/protocol-core` into `main` on 6 November 2026. Development continues on
`feat/protocol-core` and reaches `main` through pull requests, so the site follows `main`:

1. The production branch is `main` (Settings → Builds → Git branch). Switching it in Cloudflare is the
   owner's step, taken once the commit that points the site's links at `main` has merged there.
2. Done on 7 November 2026: every repository link names `main`
   (`https://github.com/adihack/kcoap/blob/main/<path>`, or `tree/` for a folder). `scripts/check-site` fails
   when two links name different branches.
3. Done: no page explains the branch any more. The install steps that did went with the clone when the site
   moved to Maven Central.
4. Done: a ruleset requires the "Website" check on `main`, beside the DCO check and the eight CI checks.

## With each release

The site deploys when `main` changes, not when a tag is pushed, so it names a new version only once its artifacts can be
installed: a release candidate when the release workflow has passed, a final release when the Central Portal deployment
is published and the artifacts are on Maven Central ([releasing](../docs/releasing.md#after-the-release)). Then, with the
version from [getting started](../docs/getting-started.md#add-kcoap-to-a-build):

- **Where the artifacts are.** A release candidate is on GitHub Packages only, a final release also on Maven Central,
  with no token. So the final 0.2.0 takes these out again: the `maven("https://maven.pkg.github.com/…")` block in every
  `repositories` of `/`, `/start/` and the guides, the step "Get a token for GitHub Packages" and its troubleshooting
  entry on `/start/`, and the last bullet under "Prerequisites" in each guide.
  `grep -rn -e 'GitHub Packages' -e '#token' web/public` lists them.

- The install steps on `/` and `/start/` and in the six platform guides: the BOM in the Kotlin DSL and the
  version in the version catalogs, and the troubleshooting entries that name the version.
- The footer's status line on every page, and its copy in TEMPLATE.md.
- `/releases/`: the lede, the fact tiles, the sentence on what is new, the static note about the latest release, the
  sentence on "Unreleased", and the badges of the Maven Central, GitHub Packages and API reference cards. The list from
  GitHub replaces the static note, so nothing that a visitor has to read is in it. A release with a checklist of its
  own gets a record like "What 0.1.0 needed".
- On the home page, the hero's status line and the release card with its list of what is new.
- The day of the release: on `/start/` and `/releases/`. It is also in the heading of the version in
  [CHANGELOG.md](../CHANGELOG.md), which is written before the tag.
- The versions of kcoap's libraries that an application names itself: `io.ktor:ktor-server-cio` in the guides for the
  JVM, Linux and browsers, Bouncy Castle and kotlinx-coroutines-test in the JVM guide
  ([libs.versions.toml](../gradle/libs.versions.toml)).
- The meta descriptions of `/start/`, `/start/jvm/` and `/releases/`, and the `lastmod` dates in
  `sitemap.xml`.
- What the guides say about the code: the "Changed (breaking)" entries of the [changelog](../CHANGELOG.md), and the
  exceptions that "Troubleshooting" quotes.

`grep -rn -F -e '<last version>' -e '<its day>' web/public web/TEMPLATE.md` lists most of the places; the records of
0.1.0 stay. Run `scripts/check-site` and commit.

## Facts with a date

Some pages state the project's state on a given day. Update them when it changes:

- The release: 0.2.0-rc2, on GitHub Packages, of 2 January 2027 ([with each release](#with-each-release)).
- **What CI has run.** The pages say that CI runs the tests on an ARM server and those of `kcoap-crypto-pq` on every
  target, and that it builds and runs a sample library from the published packages. Every one of these jobs passed on
  `main` at `518201d0`, on 31 December 2026.
- ES384 on Linux, whose timing leak is not fixed yet: the OpenSSL note in the Linux guide, for as long as
  [SECURITY.md](../SECURITY.md#not-fixed-es384-signatures-on-linux-native) has it.
- The API reference is online (https://adihack.github.io/kcoap/) since the 0.1.0 release's `docs` job ran
  again, once the `github-pages` environment allowed `v*` tags. The API reference card and the "API reference" step on
  `/releases/`, the JVM guide's next steps and the rule in TEMPLATE.md link it.
- The release-freeze meter on `/releases/`, with its legend, the table of work packages and the date beside them:
  the record of what 0.1.0 waited for, all 13 merged by 6 November 2026 (TEMPLATE.md, section 7).
- What nobody has tested or read yet, which several pages say: a run on a physical phone or on a Raspberry Pi,
  a real browser through the proxy, `coaps+ws` against a TLS server on Apple's targets, in browsers and on
  Node.js, an audit of kcoap.
  `grep -rn -i -e raspberry -e physical -e 'TLS server' -e audit web/public` lists most of the places.
- Keys in hardware, which nobody has tried with `kcoap-crypto-keystore`: `grep -rn keystore web/public` lists the places.
- The Swift smoke test, which passes in CI since its first run on 6 November 2026.
- The `lastmod` dates in `sitemap.xml`: the day on which each page last changed.
