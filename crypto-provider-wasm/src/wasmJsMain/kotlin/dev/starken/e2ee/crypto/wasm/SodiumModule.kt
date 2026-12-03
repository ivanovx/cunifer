@file:JsModule("libsodium-wrappers-sumo")
@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsModule

/**
 * Обектът на libsodium-wrappers. Взема се през износа "default" — той съществува и когато пакетът е CommonJS
 * (module.exports), и когато е ES модул с default export. Преди първо ползване трябва да е изчакан `ready`.
 */
internal external val default: SodiumApi
