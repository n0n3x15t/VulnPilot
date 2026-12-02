<script lang="ts"></script>
<!-- VulnPilot mark: a shield with a "V" and a scan line sweeping across it. Colours follow the theme. -->
<span class="logo" aria-label="VulnPilot">
  <svg viewBox="0 0 24 24" width="24" height="24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
    <defs><clipPath id="vp-shield"><path d="M12 2.2 20 5.2V11c0 4.8-3.4 8.4-8 10.8C7.4 19.4 4 15.8 4 11V5.2Z" /></clipPath></defs>
    <path d="M12 2.2 20 5.2V11c0 4.8-3.4 8.4-8 10.8C7.4 19.4 4 15.8 4 11V5.2Z" />
    <path d="M8.3 9.2 12 15.2l3.7-6" />
    <g clip-path="url(#vp-shield)"><line class="sweep-line" x1="3" x2="21" y1="6" y2="6" stroke-width="1.2" opacity=".9" /></g>
  </svg>
  <span class="word"><span class="v">vuln</span><b>pilot</b></span>
</span>

<style>
  .logo{display:inline-flex;align-items:center;gap:9px;color:var(--g);font-weight:800;font-size:15px;letter-spacing:.03em}
  svg{filter:drop-shadow(0 0 6px rgb(var(--acc) / .45))}
  .word .v{color:var(--fg);font-weight:500}
  .word b{font-weight:800}
  .sweep-line{animation:scan 2.8s ease-in-out infinite}
  @keyframes scan{0%{transform:translateY(0);opacity:0}15%{opacity:.9}85%{opacity:.9}100%{transform:translateY(13px);opacity:0}}
  @media (prefers-reduced-motion: reduce){.sweep-line{animation:none;transform:translateY(6px)}}
</style>
