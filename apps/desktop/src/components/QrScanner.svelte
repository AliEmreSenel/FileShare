<script lang="ts">
  // Point the camera at someone's FileShare QR code. Uses the built-in
  // BarcodeDetector where there is one, otherwise decodes frames with jsQR.
  import { onDestroy, onMount } from 'svelte';
  import { parseScanned, type Scanned } from '../lib/qr';

  export let onResult: (s: Scanned) => void;

  let video: HTMLVideoElement;
  let stream: MediaStream | null = null;
  let error = '';
  let hint = '';
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | null = null;

  type Detect = (v: HTMLVideoElement) => Promise<string | null>;

  async function detector(): Promise<Detect> {
    const BD = (globalThis as any).BarcodeDetector;
    if (BD && (await BD.getSupportedFormats?.())?.includes('qr_code')) {
      const d = new BD({ formats: ['qr_code'] });
      return async (v) => (await d.detect(v))[0]?.rawValue ?? null;
    }
    const jsQR = (await import('jsqr')).default;
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d', { willReadFrequently: true })!;
    return async (v) => {
      const w = v.videoWidth;
      const h = v.videoHeight;
      if (!w || !h) return null;
      // Scale down: QR codes decode fine at ~640px and it's much faster.
      const k = Math.min(1, 640 / Math.max(w, h));
      canvas.width = Math.round(w * k);
      canvas.height = Math.round(h * k);
      ctx.drawImage(v, 0, 0, canvas.width, canvas.height);
      const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
      return jsQR(img.data, img.width, img.height, { inversionAttempts: 'dontInvert' })?.data ?? null;
    };
  }

  onMount(async () => {
    if (!navigator.mediaDevices?.getUserMedia) {
      error = "This device can't use the camera here. Type their code instead.";
      return;
    }
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: 'environment' } },
        audio: false,
      });
    } catch (e) {
      const name = (e as DOMException)?.name;
      error =
        name === 'NotAllowedError'
          ? 'FileShare needs the camera to scan. Allow it in Settings, or type their code instead.'
          : `The camera didn't start (${name ?? e}). Type their code instead.`;
      return;
    }
    if (stopped) return stop();
    video.srcObject = stream;
    await video.play().catch(() => {});
    let detect: Detect;
    try {
      detect = await detector();
    } catch {
      // A part of the page that's only loaded now: the server has another version.
      stop();
      error = 'FileShare was updated. Reload the page to scan, or type their code instead.';
      return;
    }
    const loop = async () => {
      if (stopped) return;
      const text = await detect(video).catch(() => null);
      if (text) {
        const result = parseScanned(text);
        if (result) {
          stop();
          onResult(result);
          return;
        }
        hint = "That isn't a FileShare code.";
      }
      timer = setTimeout(loop, 150);
    };
    void loop();
  });

  function stop() {
    stopped = true;
    if (timer) clearTimeout(timer);
    stream?.getTracks().forEach((t) => t.stop());
    stream = null;
  }
  onDestroy(stop);
</script>

{#if error}
  <p class="msg">{error}</p>
{:else}
  <div class="view">
    <!-- svelte-ignore a11y_media_has_caption -->
    <video bind:this={video} playsinline muted autoplay></video>
    <span class="frame"></span>
  </div>
  <p class="msg">{hint || 'Point the camera at their FileShare code.'}</p>
{/if}

<style>
  .view {
    position: relative;
    width: min(100%, 360px);
    aspect-ratio: 1;
    margin: 8px auto 0;
    border-radius: var(--radius);
    overflow: hidden;
    background: #000;
  }

  video {
    width: 100%;
    height: 100%;
    object-fit: cover;
  }

  .frame {
    position: absolute;
    inset: 18%;
    border: 3px solid rgba(255, 255, 255, 0.85);
    border-radius: 16px;
    box-shadow: 0 0 0 999px rgba(0, 0, 0, 0.25);
  }

  .msg {
    text-align: center;
    font-size: 14px;
    color: var(--text-2);
    margin: 12px 0;
  }
</style>
