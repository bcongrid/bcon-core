// ERZEUGT von tools/gen_tokens.py aus web/bcon_tokens.css - nicht von Hand aendern.
// b:con-Design-Tokens fuer Geraeteseiten (Box, Funkbruecke, Relay, talk, Geraeteseite).
#pragma once

namespace bcon {
namespace tokens {

// :root (hell) + html[data-theme=dark] + Dunkel nach Geraeteeinstellung, ohne Leerraum
constexpr char kCss[] =
    ":root{--bg:#faf9f6;--surface:#f5f5f0;--surface-2:#f9f9f6;--field:#fff;--text:#222;--text-dim:#555;--text-muted:#888;--link:#222;--line:#ddd;--line-soft:#eee;--line-head:#ccc;--accent:#c44;--ok:#4a4;--warn:#e0a030;--danger:#c44;--radius:4px;--radius-lg:8px;--font:Georgia,serif;--c1:var(--surface);--c2:var(--surface-2);--ctext:var(--text-dim)}"
    "html[data-theme=dark]{--bg:#181818;--surface:#242424;--surface-2:#1e1e1e;--field:#2a2a2a;--text:#ddd;--text-dim:#bbb;--text-muted:#999;--link:#9bf;--line:#444;--line-soft:#333;--line-head:#444;--accent:#f77;--ok:#6c6;--warn:#e0b050;--danger:#f77}"
    "@media(prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#181818;--surface:#242424;--surface-2:#1e1e1e;--field:#2a2a2a;--text:#ddd;--text-dim:#bbb;--text-muted:#999;--link:#9bf;--line:#444;--line-soft:#333;--line-head:#444;--accent:#f77;--ok:#6c6;--warn:#e0b050;--danger:#f77}}";

}  // namespace tokens
}  // namespace bcon
