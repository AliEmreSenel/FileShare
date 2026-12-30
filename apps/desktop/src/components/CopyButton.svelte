<script lang="ts">
  export let text: string;
  export let label: string;

  let done = '';
  async function copy() {
    // Browsers only have it for pages that came over HTTPS, and may refuse.
    const copied = navigator.clipboard?.writeText(text) ?? Promise.reject();
    done = await copied.then(() => 'Copied', () => "Couldn't copy");
    setTimeout(() => (done = ''), 2000);
  }
</script>

<button type="button" class="btn plain" onclick={copy}><span role="status">{done || label}</span></button>
