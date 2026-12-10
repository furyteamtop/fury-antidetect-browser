#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Bogdan Shapovalov and the Fury authors
"""The audio fingerprint, which is one float that a whole industry reads.

The classic probe is an OfflineAudioContext rendering an oscillator through a
DynamicsCompressor and summing the samples. Different audio stacks disagree in
the last few bits, so the sum identifies the stack. Every fingerprinting library
computes it the same way, so this script computes it the same way too.

What 0040 claims, and each part is separately checkable:

  * the sum MOVED, and moves with the SEED.
  * rendering the same graph twice gives the SAME sum. The perturbation is a
    function of (seed, channel, sample index), so a detector that renders twice
    and compares finds nothing. A value that moved between runs would be a far
    stronger signal than an unspoofed one.
  * the noise is INSIDE the DynamicsCompressor, where machines differ, and
    nowhere else: a graph of copies and gains renders exactly what real Chrome
    renders, and a gain after the compressor is still exact. anti.bot checks
    both (10.12.2026); the old perturbation of the whole rendered buffer
    failed them.
  * the amplitude stays under 3e-5 per sample. That is about one
    least-significant bit of 16-bit audio, some eight bits above the float32
    floor: inaudible, below the noise of any real converter, and still enough
    to move the sum.
  * SILENCE AND FLAT RUNS STAY EXACT. An unconnected oscillator renders exact
    zeros on every machine, a constant source renders its constant; noise
    there hides nothing and is caught by comparing with 0. fv.pro renders an
    unconnected 0 Hz oscillator into 100 samples and called us "not real" for
    it on 27.09.2026 — a real Chrome passes. Only a moving signal is perturbed.
  * `baseLatency` and `outputLatency` come from the persona, because both are
    hardware-derived and cluster per OS. `outputLatency` is checked to be a
    plausible duration rather than merely equal: a negative or absurd latency
    would be its own tell.

Usage: core/verify/verify-0040.py <core binary>
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import Claims, launch  # noqa: E402

CORE = sys.argv[1]

# Under 2^31: the core reads seeds through GetInt, which is a signed 32-bit
# int, and a larger value is dropped rather than clamped. See
# shared-rs/src/persona.rs::sub_seed.
SEED_A = 0x0AD10001
SEED_B = 0x0AD10002

# A Windows/WASAPI-shaped pair. Not this Mac's.
LATENCY = 0.0213333333333333

# Word for word what the fingerprinting libraries do.
PROBE = """
(async () => {
  const render = async () => {
    const ctx = new OfflineAudioContext(1, 44100, 44100);
    const osc = ctx.createOscillator();
    osc.type = 'triangle';
    osc.frequency.value = 10000;
    const comp = ctx.createDynamicsCompressor();
    comp.threshold.value = -50;
    comp.knee.value = 40;
    comp.ratio.value = 12;
    comp.attack.value = 0;
    comp.release.value = 0.25;
    osc.connect(comp); comp.connect(ctx.destination);
    osc.start(0);
    const buf = await ctx.startRendering();
    const d = buf.getChannelData(0);
    let sum = 0, peak = 0;
    for (let i = 4500; i < 5000; i++) { sum += Math.abs(d[i]); }
    for (let i = 0; i < d.length; i++) { peak = Math.max(peak, Math.abs(d[i])); }
    return {sum, peak, first: Array.from(d.slice(4500, 4505))};
  };

  const one = await render();
  const two = await render();

  const live = new AudioContext();
  const latency = {base: live.baseLatency, output: live.outputLatency,
                   rate: live.sampleRate};
  live.close();

  return JSON.stringify({one, two, latency});
})()
"""


# What fv.pro renders, and a constant source beside it.
FLAT = """
(async () => {
  const silent = new OfflineAudioContext(1, 100, 44100);
  const o = silent.createOscillator();
  o.frequency.value = 0;
  o.start(0);
  const s = (await silent.startRendering()).getChannelData(0);
  const flat = new OfflineAudioContext(1, 1000, 44100);
  const k = flat.createConstantSource();
  k.offset.value = 0.5;
  k.connect(flat.destination);
  k.start(0);
  const f = (await flat.startRendering()).getChannelData(0);
  return JSON.stringify({
    silentNonZero: Array.from(s).filter(v => v !== 0).length,
    flatOff: Array.from(f).filter(v => v !== 0.5).length,
  });
})()
"""


# What anti.bot checks (10.12.2026), and what every real Chrome does exactly:
# a buffer through a gain of 2 is exactly twice itself, a plain copy is the
# input to the bit, and the same holds after a compressor: whatever the noise
# did inside it travels on like the machine's own rounding.
EXACT = """
(async () => {
  const n = 2048, ctx = new OfflineAudioContext(4, n, 44100);
  const buf = ctx.createBuffer(1, n, 44100), d = buf.getChannelData(0);
  let x = 12345;
  for (let i = 0; i < n; i++) { x = (x * 1103515245 + 12345) >>> 0; d[i] = (x / 4294967296) - 0.5; }
  const m = ctx.createChannelMerger(4);
  const src = ctx.createBufferSource(); src.buffer = buf;
  const g2 = ctx.createGain(); g2.gain.value = 2;
  src.connect(m, 0, 0); src.connect(g2); g2.connect(m, 0, 1);
  const osc = ctx.createOscillator(); osc.type = 'triangle'; osc.frequency.value = 10000;
  const comp = ctx.createDynamicsCompressor();
  const cg = ctx.createGain(); cg.gain.value = 2;
  osc.connect(comp); comp.connect(m, 0, 2); comp.connect(cg); cg.connect(m, 0, 3);
  m.connect(ctx.destination); src.start(0); osc.start(0);
  const out = await ctx.startRendering();
  const c = [0, 1, 2, 3].map(i => out.getChannelData(i));
  let copyOff = 0, gainOff = 0, compGainOff = 0, compNonZero = 0;
  for (let i = 0; i < n; i++) {
    if (c[0][i] !== d[i]) copyOff++;
    if (c[1][i] !== Math.fround(2 * d[i])) gainOff++;
    if (c[3][i] !== Math.fround(2 * c[2][i])) compGainOff++;
    if (c[2][i] !== 0) compNonZero++;
  }
  return JSON.stringify({copyOff, gainOff, compGainOff, compNonZero});
})()
"""


def main():
    claims = Claims("0040 — audio", CORE)

    config = {"noise": {"audioSeed": SEED_A},
              "audio": {"outputLatency": LATENCY}}
    with launch(CORE, config) as s:
        a = json.loads(s.js(PROBE))
        print(f"  seed A sum: {a['one']['sum']!r}")
        print(f"  latency: {a['latency']}")

        claims.check(a["one"]["sum"] == a["two"]["sum"],
                     f"rendering the same graph twice gives the same sum — a "
                     f"value that moved between runs would be a stronger signal "
                     f"than no noise at all ({a['one']['sum']} twice)")
        claims.check(a["one"]["first"] == a["two"]["first"],
                     "and the individual samples match too, not just their sum")

        exact = json.loads(s.js(EXACT))
        claims.check(exact["copyOff"] == 0 and exact["gainOff"] == 0,
                     f"a buffer copied through the graph is the input to the bit, "
                     f"and through a gain of 2 exactly twice it "
                     f"({exact['copyOff']} and {exact['gainOff']} of 2048 off)")
        claims.check(exact["compNonZero"] > 0 and exact["compGainOff"] == 0,
                     f"after the compressor, a gain of 2 is still exactly twice "
                     f"what the compressor put out: the noise is inside the node, "
                     f"not laid over the result "
                     f"({exact['compGainOff']} of {exact['compNonZero']} off)")

        flat = json.loads(s.js(FLAT))
        claims.check(flat["silentNonZero"] == 0,
                     f"an unconnected 0 Hz oscillator renders exact zeros — "
                     f"fv.pro's check ({flat['silentNonZero']} of 100 not zero)")
        claims.check(flat["flatOff"] == 0,
                     f"a constant source renders exactly its constant "
                     f"({flat['flatOff']} of 1000 samples off 0.5)")

        claims.check(abs(a["latency"]["output"] - LATENCY) < 1e-12,
                     f"outputLatency is the persona's "
                     f"(got {a['latency']['output']})")
        claims.check(0 < a["latency"]["output"] < 1,
                     f"and it is a plausible duration — a negative or absurd "
                     f"latency is its own tell ({a['latency']['output']} s)")
        claims.check(0 < a["latency"]["base"] <= a["latency"]["output"],
                     f"baseLatency is positive and no larger than the output "
                     f"latency it is part of "
                     f"({a['latency']['base']} <= {a['latency']['output']})")

    with launch(CORE, {"noise": {"audioSeed": SEED_B}}) as s:
        b = json.loads(s.js(PROBE))
        print(f"  seed B sum: {b['one']['sum']!r}")
        claims.check(b["one"]["sum"] != a["one"]["sum"],
                     f"a different seed sums differently — otherwise every "
                     f"profile shares one audio hash "
                     f"({b['one']['sum']} vs {a['one']['sum']})")

    with launch(CORE, None) as s:
        bare = json.loads(s.js(PROBE))
        print(f"  unconfigured sum: {bare['one']['sum']!r}")

        moved = abs(a["one"]["sum"] - bare["one"]["sum"])
        claims.check(moved > 0,
                     f"the noised sum differs from the unconfigured one by "
                     f"{moved:.3e}")
        per_sample = max(
            abs(x - y) for x, y in zip(a["one"]["first"], bare["one"]["first"]))
        claims.check(per_sample < 3e-5,
                     f"but no single sample moved by more than {per_sample:.3e} "
                     f"— about one LSB of 16-bit audio, below the noise floor of "
                     f"any real converter")
        claims.control(
            bare["one"]["sum"] == bare["two"]["sum"]
            and bare["one"]["sum"] != a["one"]["sum"],
            f"an unconfigured build renders a stable sum of its own, so the "
            f"numbers above came from the seed (got {bare['one']['sum']!r})",
        )

    # baseLatency is the host's buffer (256 frames on a Mac, 0.0053 s) unless
    # the persona says otherwise, and the persona's answers only the default
    # "interactive" context: "playback" asks for a bigger buffer on every real
    # machine.
    hints = """
    (() => {
      const r = {};
      for (const h of ['interactive', 'playback']) {
        const c = new AudioContext({latencyHint: h});
        r[h] = c.baseLatency;
        c.close();
      }
      const d = new AudioContext();
      r.default = d.baseLatency;
      d.close();
      return JSON.stringify(r);
    })()
    """
    with launch(CORE, None) as s:
        host = json.loads(s.js(hints))
    with launch(CORE, {"audio": {"baseLatency": 0.02}}) as s:
        phone = json.loads(s.js(hints))
    print(f"  baseLatency host {host}, persona 0.02 {phone}")
    claims.check(phone["default"] == 0.02 and phone["interactive"] == 0.02
                 and host["default"] != 0.02,
                 f"the default context's baseLatency is the persona's "
                 f"({phone['default']}; the host's is {host['default']})")
    claims.check(phone["playback"] == host["playback"],
                 f"and a context asking for playback latency keeps the host's "
                 f"larger buffer ({phone['playback']})")

    return claims.done()


if __name__ == "__main__":
    sys.exit(main())
