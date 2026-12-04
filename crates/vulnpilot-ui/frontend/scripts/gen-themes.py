#!/usr/bin/env python3
"""Generates src/themes.css. Each theme declares ~14 core colours (from the palette's published values);
every other token (severity pills, alerts, hover/selection, gradients) is derived with color-mix so a new
theme is one entry here. Run: python3 scripts/gen-themes.py"""
import pathlib

# id: (label, family, dark?, core)  core keys: bg panel surface line fg mute acc bad good warn info hi ink
T = {
 'ayu-dark': ('Ayu Dark', 'Ayu', True, dict(bg='#0B0E14', panel='#0F131A', surface='#131721', line='#1F2430', fg='#BFBDB6', mute='#6C7380', acc='#E6B450', bad='#F07178', good='#AAD94C', warn='#FFB454', info='#59C2FF', hi='#FF8F40', ink='#1A1300')),
 'ayu-light': ('Ayu Light', 'Ayu', False, dict(bg='#FCFCFC', panel='#F3F4F5', surface='#FFFFFF', line='#E1E3E5', fg='#5C6166', mute='#8A9199', acc='#E6902A', bad='#E65050', good='#6CA300', warn='#C98A00', info='#2D8FD4', hi='#E8761E', ink='#FFFFFF')),
 'tokyo-night': ('Tokyo Night', 'Tokyo Night', True, dict(bg='#13141C', panel='#16161E', surface='#1B1C27', line='#2A2E42', fg='#C0CAF5', mute='#6B7396', acc='#7AA2F7', bad='#F7768E', good='#9ECE6A', warn='#E0AF68', info='#7DCFFF', hi='#FF9E64', ink='#0B1020')),
 'tokyo-light': ('Tokyo Night Light', 'Tokyo Night', False, dict(bg='#E1E2E7', panel='#D5D6DB', surface='#EEEFF3', line='#B9BBC6', fg='#343B58', mute='#6C7194', acc='#2E5BB8', bad='#B03A55', good='#3F6B1F', warn='#8F5E15', info='#0F7FA6', hi='#B05A1E', ink='#FFFFFF')),
 'catppuccin-mocha': ('Catppuccin Mocha', 'Catppuccin', True, dict(bg='#181825', panel='#1E1E2E', surface='#252537', line='#313244', fg='#CDD6F4', mute='#7F849C', acc='#CBA6F7', bad='#F38BA8', good='#A6E3A1', warn='#F9E2AF', info='#89B4FA', hi='#FAB387', ink='#1E1E2E')),
 'catppuccin-latte': ('Catppuccin Latte', 'Catppuccin', False, dict(bg='#EFF1F5', panel='#E6E9EF', surface='#FFFFFF', line='#CCD0DA', fg='#4C4F69', mute='#7C7F93', acc='#8839EF', bad='#D20F39', good='#40A02B', warn='#B8730F', info='#1E66F5', hi='#E0540A', ink='#FFFFFF')),
 'gruvbox-dark': ('Gruvbox Dark', 'Gruvbox', True, dict(bg='#1D2021', panel='#242627', surface='#282828', line='#3C3836', fg='#EBDBB2', mute='#928374', acc='#FABD2F', bad='#FB4934', good='#B8BB26', warn='#FE8019', info='#83A598', hi='#FE8019', ink='#1D2021')),
 'gruvbox-light': ('Gruvbox Light', 'Gruvbox', False, dict(bg='#FBF1C7', panel='#F2E5BC', surface='#FDF6D3', line='#D5C4A1', fg='#3C3836', mute='#7C6F64', acc='#B57614', bad='#9D0006', good='#79740E', warn='#AF3A03', info='#076678', hi='#AF3A03', ink='#FBF1C7')),
 'solarized-dark': ('Solarized Dark', 'Solarized', True, dict(bg='#002B36', panel='#00323E', surface='#073642', line='#17505C', fg='#93A1A1', mute='#657B83', acc='#B58900', bad='#DC322F', good='#859900', warn='#CB4B16', info='#268BD2', hi='#CB4B16', ink='#002B36')),
 'solarized-light': ('Solarized Light', 'Solarized', False, dict(bg='#FDF6E3', panel='#F5EEDA', surface='#FFFBEE', line='#DDD6C1', fg='#586E75', mute='#93A1A1', acc='#B58900', bad='#DC322F', good='#859900', warn='#CB4B16', info='#268BD2', hi='#CB4B16', ink='#FDF6E3')),
}

def block(tid, dark, c):
    core = ';'.join(f'--{k}:{v}' for k, v in c.items())
    scheme = 'dark' if dark else 'light'
    scrim = 'rgba(2,3,6,.66)' if dark else 'rgba(24,26,30,.4)'
    elev = ('0 1px 0 rgba(255,255,255,.03) inset,0 10px 30px -14px rgba(0,0,0,.6)' if dark else '0 1px 2px rgba(20,20,20,.06),0 10px 24px -14px rgba(20,20,20,.22)')
    elevlg = ('0 1px 0 rgba(255,255,255,.04) inset,0 24px 60px -20px rgba(0,0,0,.7)' if dark else '0 1px 2px rgba(20,20,20,.07),0 26px 60px -22px rgba(20,20,20,.3)')
    return f':root[data-theme="{tid}"]{{color-scheme:{scheme};\n  {core};\n  --scrim:{scrim};--elev:{elev};--elev-lg:{elevlg}}}\n'

DERIVED = '''
/* ---- derived tokens: identical rules for every generated theme ------------------------------------------ */
%SEL%{
  --bg2:color-mix(in srgb,var(--bg) 55%,var(--panel));
  --hover:color-mix(in srgb,var(--surface) 90%,var(--fg));
  --sel:color-mix(in srgb,var(--surface) 82%,var(--acc));
  --line2:color-mix(in srgb,var(--line) 55%,var(--bg));
  --field:var(--bg);--code:var(--bg);
  --fg2:color-mix(in srgb,var(--fg) 84%,var(--bg));
  --dim:color-mix(in srgb,var(--fg) 66%,var(--bg));
  --acc2:color-mix(in srgb,var(--acc) 72%,#fff);
  --acc-ink:var(--ink);
  --acc-soft:color-mix(in srgb,var(--acc) 17%,var(--bg));
  --acc-line:color-mix(in srgb,var(--acc) 46%,var(--bg));
  --acc-text:color-mix(in srgb,var(--acc) 78%,var(--fg));
  --grad:linear-gradient(135deg,var(--acc2),var(--acc));
  --glow:color-mix(in srgb,var(--acc) 30%,transparent);
  --kev-bg:color-mix(in srgb,var(--bad) 26%,var(--bg));--kev-fg:color-mix(in srgb,var(--bad) 70%,var(--fg));--kev-glow:color-mix(in srgb,var(--bad) 40%,transparent);
  --crit-bg:color-mix(in srgb,var(--bad) 18%,var(--bg));--crit-fg:color-mix(in srgb,var(--bad) 82%,var(--fg));
  --high-bg:color-mix(in srgb,var(--hi) 18%,var(--bg));--high-fg:color-mix(in srgb,var(--hi) 82%,var(--fg));
  --med-bg:color-mix(in srgb,var(--warn) 18%,var(--bg));--med-fg:color-mix(in srgb,var(--warn) 82%,var(--fg));
  --low-bg:color-mix(in srgb,var(--info) 18%,var(--bg));--low-fg:color-mix(in srgb,var(--info) 82%,var(--fg));
  --info-bg:color-mix(in srgb,var(--mute) 18%,var(--bg));--info-fg:var(--dim);
  --bar-crit:var(--bad);--bar-high:var(--hi);--bar-med:var(--warn);--bar-low:var(--info);
  --sev-crit:var(--bad);--sev-high:var(--hi);--sev-med:var(--warn);--sev-low:var(--info);--sev-info:var(--mute);
  --alert-bg:color-mix(in srgb,var(--bad) 13%,var(--bg));--alert-line:color-mix(in srgb,var(--bad) 36%,var(--bg));
  --alert-fg:color-mix(in srgb,var(--fg) 82%,var(--bad));--alert-sub:color-mix(in srgb,var(--fg) 60%,var(--bad));
  --danger-bg:var(--alert-bg);--ok-bg:color-mix(in srgb,var(--good) 15%,var(--bg));--warn-bg:color-mix(in srgb,var(--warn) 15%,var(--bg));
}
'''

out = ['/* GENERATED by scripts/gen-themes.py: do not edit by hand. */\n']
for tid, (label, fam, dark, c) in T.items():
    out.append(block(tid, dark, c))
out.append(DERIVED.replace('%SEL%', ',\n'.join(f':root[data-theme="{t}"]' for t in T)))
p = pathlib.Path(__file__).resolve().parent.parent / 'src' / 'themes.css'
p.write_text(''.join(out))
# Emit the TS registry too so the two can never drift.
ts = ['export const GENERATED_THEMES = [\n']
for tid, (label, fam, dark, c) in T.items():
    ts.append(f"  {{ id: '{tid}', label: '{label}', family: '{fam}', dark: {str(dark).lower()}, dot: '{c['acc']}', bg: '{c['bg']}', note: '{'dark' if dark else 'light'}' }},\n")
ts.append('] as const;\n')
(pathlib.Path(__file__).resolve().parent.parent / 'src' / 'lib' / 'themes.generated.ts').write_text(''.join(ts))
print('wrote', p, 'and themes.generated.ts for', len(T), 'themes')
