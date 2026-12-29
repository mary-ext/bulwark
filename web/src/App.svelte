<script lang="ts">
	import { ok } from '@oazapfts/runtime';

	import * as api from './api/generated';
	import type { StatusResponse } from './api/generated';
	import AppShell from './components/AppShell.svelte';
	import Toast from './components/Toast.svelte';
	import { router } from './lib/router.svelte';
	import { session } from './lib/session.svelte';
	import { toaster } from './lib/toast.svelte';
	import Clients from './views/Clients.svelte';
	import Dashboard from './views/Dashboard.svelte';
	import Filters from './views/Filters.svelte';
	import Login from './views/Login.svelte';
	import QueryLog from './views/QueryLog.svelte';
	import Settings from './views/Settings.svelte';
	import Upstreams from './views/Upstreams.svelte';

	let status = $state<StatusResponse | null>(null);
	let loading = $state(true);

	const refreshStatus = async () => {
		try {
			status = await ok(api.status());
			session.clear();
		} catch {
			toaster.show('Failed to reach server', true);
		} finally {
			loading = false;
		}
	};

	const logout = async () => {
		try {
			await ok(api.logout());
		} catch {
			// local logout still applies.
		}
		if (status) {
			status = { ...status, authed: false };
		}
		await refreshStatus();
	};

	refreshStatus();

	const authed = $derived(status?.authed === true && !status?.setup_needed && !session.expired);

	$effect(() => {
		if (session.expired) {
			toaster.show('Session expired — please sign in again', true);
		}
	});
</script>

{#if loading}
	<div class="boot muted">Loading…</div>
{:else if !authed}
	<Login {status} onAuthed={refreshStatus} />
{:else}
	<AppShell {status} onLogout={logout}>
		{#if router.route === 'dashboard'}
			<Dashboard />
		{:else if router.route === 'querylog'}
			<QueryLog />
		{:else if router.route === 'filters'}
			<Filters />
		{:else if router.route === 'upstreams'}
			<Upstreams />
		{:else if router.route === 'clients'}
			<Clients />
		{:else if router.route === 'settings'}
			<Settings />
		{/if}
	</AppShell>
{/if}

<Toast />

<style>
	.boot {
		display: grid;
		place-items: center;
		min-height: 100dvh;
	}
</style>
