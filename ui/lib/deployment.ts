import { isCloud } from "./shared/env";

export const PROWLER_CLOUD_ONLY_TOOLTIP = "Available only in Prooflane Cloud";

export const isGroupedJiraDispatchEnabled = (): boolean => isCloud();
