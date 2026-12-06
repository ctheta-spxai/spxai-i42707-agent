import { defineAgent } from "@grok/agent-sdk";
import { runRtEnum } from "./rt-env";

const agent = defineAgent({});
runRtEnum();
export default agent;
