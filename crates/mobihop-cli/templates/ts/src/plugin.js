// 由 jco componentize 打包。WIT import 的绑定名以 jco 生成结果为准；
// 不同 jco 版本可能需要 --import-bindings，详见 README。
import { log } from "mhop:plugin/host";
import { add as addPure, describeEvent } from "./logic.js";

export function ping() {
  log("info", "plugin ping");
}

export function add(a, b) {
  return addPure(a, b);
}

export function shutdown() {
  log("info", "plugin shutdown");
}

export function onEvent(topic, payload) {
  log("info", describeEvent(topic, payload));
}
