/**
 * Permissioned spaces: spelling their addresses and scopes, and reading them
 * back. No requests and no sign-in here, so any code can import it.
 */
export { grantsScope } from "../scope-grants.js";
export { spaceScope, type SpaceScope } from "./scope.js";
export {
  parseSpaceRecordUri,
  parseSpaceUri,
  spaceRecordUri,
  spaceUri,
  type SpaceParts,
  type SpaceRecordParts,
} from "./uri.js";
