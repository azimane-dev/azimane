/**
 * Optional procedural Web Audio telemetry synthesizer (muted by default).
 * Produces subtle tactical clicks for safe traffic and low crimson warning pulses for intercepts.
 */
export class TelemetryAudio {
  constructor() {
    this.enabled = false;
    this.ctx = null;
  }

  toggle() {
    this.enabled = !this.enabled;
    if (this.enabled && !this.ctx) {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (AudioCtx) this.ctx = new AudioCtx();
    }
    if (this.enabled && this.ctx && this.ctx.state === 'suspended') {
      this.ctx.resume().catch(() => {});
    }
    return this.enabled;
  }

  playEvent(evt) {
    if (!this.enabled || !this.ctx) return;
    const now = this.ctx.currentTime;

    if (evt.severity === 'CRITICAL' || evt.severity === 'HIGH') {
      // Tactical low sub-pulse + sharp alert ping
      const osc1 = this.ctx.createOscillator();
      const g1 = this.ctx.createGain();
      osc1.type = 'sawtooth';
      osc1.frequency.setValueAtTime(140, now);
      osc1.frequency.exponentialRampToValueAtTime(58, now + 0.22);
      g1.gain.setValueAtTime(0.08, now);
      g1.gain.exponentialRampToValueAtTime(0.001, now + 0.24);
      osc1.connect(g1).connect(this.ctx.destination);
      osc1.start(now);
      osc1.stop(now + 0.25);

      const osc2 = this.ctx.createOscillator();
      const g2 = this.ctx.createGain();
      osc2.type = 'triangle';
      osc2.frequency.setValueAtTime(880, now);
      osc2.frequency.setValueAtTime(620, now + 0.08);
      g2.gain.setValueAtTime(0.05, now);
      g2.gain.exponentialRampToValueAtTime(0.001, now + 0.16);
      osc2.connect(g2).connect(this.ctx.destination);
      osc2.start(now);
      osc2.stop(now + 0.17);
    } else {
      // Crisp micro-tick for safe telemetry
      const osc = this.ctx.createOscillator();
      const gain = this.ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(1240, now);
      gain.gain.setValueAtTime(0.015, now);
      gain.gain.exponentialRampToValueAtTime(0.0005, now + 0.035);
      osc.connect(gain).connect(this.ctx.destination);
      osc.start(now);
      osc.stop(now + 0.04);
    }
  }
}
