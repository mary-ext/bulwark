<script lang="ts">
	import Icon from './Icon.svelte';

	let {
		onNewer,
		onOlder,
	}: {
		/** shows the previous page, or `null` if this is the first one. */
		onNewer: (() => void) | null;
		/** shows the next page, or `null` if this is the last one. */
		onOlder: (() => void) | null;
	} = $props();
</script>

<div class="pagination">
	<button class="btn btn-sm" disabled={onNewer === null} onclick={onNewer}>
		<Icon name="chevronRight" size={14} class="flip" /> Newer
	</button>
	<button class="btn btn-sm" disabled={onOlder === null} onclick={onOlder}>
		Older <Icon name="chevronRight" size={14} />
	</button>
</div>

<style>
	.pagination {
		display: flex;
		align-items: center;
		justify-content: center;
		gap: var(--sp-3);
		margin-top: var(--sp-4);
	}
	.pagination :global(.flip) {
		transform: rotate(180deg);
	}
</style>
