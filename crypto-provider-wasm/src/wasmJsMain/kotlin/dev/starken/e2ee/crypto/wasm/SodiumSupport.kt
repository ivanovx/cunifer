@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

internal val sodium: SodiumApi get() = default

internal const val SODIUM_KEY_SIZE = 32
