<script module lang="ts">
	declare const turnstile: any;
</script>

<script lang="ts">
	import { onMount } from 'svelte';

	let {
		successCallback,
		errorCallback,
		expiredCallback
	}: {
		successCallback: (token: string) => void;
		errorCallback: (error: string) => void;
		expiredCallback?: () => void;
	} = $props();

	// Test
	//const siteKey = '1x00000000000000000000AA';
	// Prod
	const siteKey = '0x4AAAAAAGqYzCg0i5GVr25n';

	let turnstileContainer: HTMLElement;
	let widgetId: string | undefined;

	function renderWidget() {
		if (!turnstileContainer || typeof turnstile === 'undefined') {
			return;
		}

		const options = {
			theme: 'light',
			sitekey: siteKey,
			callback: function (token: string) {
				successCallback(token);
			},
			'error-callback': function (error: string) {
				errorCallback(error);
			},
			'expired-callback': function () {
				expiredCallback?.();
				reset();
			},
			'timeout-callback': function () {
				expiredCallback?.();
				reset();
			}
		};

		widgetId = turnstile.render(turnstileContainer, options);
	}

	export function reset() {
		if (widgetId && typeof turnstile !== 'undefined') {
			turnstile.reset(widgetId);
		}
	}

	onMount(() => {
		let check = document.getElementById('cloudflare-turnstile-script') as HTMLScriptElement | null;
		if (!check) {
			const script = document.createElement('script');
			script.id = 'cloudflare-turnstile-script';
			script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
			script.async = true;
			script.defer = true;

			script.addEventListener('load', renderWidget);
			document.head.appendChild(script);
		} else if (typeof turnstile !== 'undefined') {
			renderWidget();
		} else {
			check.addEventListener('load', renderWidget);
		}

		return () => {
			const script = document.getElementById('cloudflare-turnstile-script');
			script?.removeEventListener('load', renderWidget);
			if (widgetId && typeof turnstile !== 'undefined') {
				turnstile.remove(widgetId);
				widgetId = undefined;
			}
		};
	});
</script>

<div id="turnstile-container" bind:this={turnstileContainer}></div>
