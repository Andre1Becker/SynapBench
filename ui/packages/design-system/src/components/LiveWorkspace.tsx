/**
 * WP12 live product API workspace.
 *
 * Connects this browser to the same-origin WP13 product API with a one-time
 * enrollment token (sent in the `X-Enrollment-Token` header, never stored),
 * keeps the CSRF token in memory only and renders the live task list plus the
 * stored task event stream over fetch-based SSE with cursor reconnect, replay
 * and an explicit visible resync state. A paired browser resumes its session by
 * itself. The owner write section submits one task id plus its required bounded goal,
 * offers the selected task's pause, stop, cancel and resume controls and sends a
 * confirmed note-only steering request, each only after an explicit
 * confirmation (one request per user action, never retried automatically).
 * The approval inbox loads pending approvals only on explicit request and
 * sends one confirmed approve or deny decision bound to the approval
 * summary's scope hash. The read-only Extensions section loads the project's
 * live extension metadata only on explicit request and never offers install,
 * review, activate, deactivate or revoke controls. Composer drafts are kept
 * in local storage per project and task and are never sent. When the service
 * answers that the session is gone, the view drops everything it holds for that
 * session, keeps the drafts and returns to the connect form.
 */

import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import {
  LIVE_API_BASE_INVALID,
  LIVE_APPROVAL_LIST_LIMIT,
  LIVE_CONTROL_ACTIONS,
  LIVE_PAUSABLE_STATUSES,
  LIVE_CONTRACT_VERSION,
  LIVE_DRAFT_INVALID,
  LIVE_EMERGENCY_MAX_SELECTED,
  LIVE_EMERGENCY_REPORT_LIMIT,
  LIVE_EXTENSIONS_LIMIT,
  LIVE_GOAL_MAX_CHARS,
  LIVE_NOTE_MAX_CHARS,
  LIVE_PAYLOAD_INVALID,
  LIVE_PIN_APPROVAL_ID_CHARS,
  LIVE_ROUTE_MODES,
  LIVE_ROUTE_POLICIES,
  LIVE_ROUTE_SCOPES,
  LIVE_ROUTE_SCOPE_LIST_LIMIT,
  LIVE_ROUTE_SCOPE_PIN_MODEL_CHARS,
  LIVE_ROUTE_SCOPE_PIN_PROVIDER_CHARS,
  LIVE_ROUTE_SCOPE_PROVIDER_LIMIT,
  LIVE_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS,
  LIVE_ROUTE_SCOPE_REF_CHARS,
  LIVE_SOURCE_LABEL,
  LIVE_STEER_MAX_ITEMS,
  LIVE_STEP_MAX,
  LIVE_STREAM_EVENT_LIMIT,
  LIVE_STREAM_PROTOCOL,
  activateLiveEmergencyStop,
  clearLiveCursor,
  clearLiveRouteScope,
  controlLiveTask,
  decideLiveApproval,
  enrollLiveDevice,
  fetchLivePairedSession,
  revokeLiveSession,
  fetchLiveEmergencyStopReport,
  fetchLiveTaskList,
  fetchLiveToolResult,
  formatLiveTimestamp,
  initialLiveStreamState,
  isLiveApprovalToken,
  isLiveGoal,
  isLiveProjectToken,
  isLiveRouteScopeToken,
  isLiveSteerNote,
  isLiveTaskToken,
  listLiveApprovals,
  listLiveExtensions,
  listLiveRouteScope,
  liveApprovalDecisionErrorLabel,
  liveErrorLabel,
  mergeLiveRouteScopeSetting,
  mergeLiveTask,
  readLiveCursor,
  readLiveDraft,
  readLiveGoalDraft,
  releaseLiveEmergencyStop,
  requestLivePinApproval,
  runLiveTaskStream,
  setLiveRouteScope,
  steerLiveTask,
  submitLiveTask,
  validateLiveApiBase,
  writeLiveCursor,
  writeLiveDraft,
  writeLiveGoalDraft,
  type LiveApprovalDecision,
  type LiveApprovalList,
  type LiveExtensionsList,
  type LiveApprovalSummary,
  type LiveControlAction,
  type LiveDraftStorage,
  type LiveEmergencySelection,
  type LiveEmergencyStopReport,
  type LiveEmergencyStopState,
  type LiveRouteScopeList,
  type LiveRouteScopeMode,
  type LiveRouteScopePolicy,
  type LiveRouteScopeScope,
  type LiveStreamSnapshot,
  type LiveTaskList,
} from '../live';
import { groupActivity, liveEntries, groupAnnouncement } from '../activity';
import { LiveEventList } from './LiveEventList';
import { LiveTaskListSection } from './LiveTaskListSection';
import {
  LIVE_APPROVAL_HEADING_ID,
  LIVE_EMERGENCY_HEADING_ID,
  LiveWorkbench,
} from './LiveWorkbench';
import { resolveAppearance, resolveTheme, THEME_ATTRIBUTES, themeStyle } from '../theme';

export interface LiveWorkspaceProps {
  apiBase?: string;
  initialProject?: string;
  fetchImpl?: typeof fetch;
  sleepImpl?: (ms: number, signal: AbortSignal) => Promise<void>;
  retryDelayMs?: (attempt: number) => number;
  storage?: LiveDraftStorage | null;
}

function defaultStorage(): LiveDraftStorage | null {
  try {
    if (typeof window === 'undefined' || !window.localStorage) {
      return null;
    }
    return window.localStorage;
  } catch {
    return null;
  }
}

function prefersDark(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return true;
  }
  return window.matchMedia('(prefers-color-scheme: dark)').matches;
}

function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false;
  }
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

const PHASE_LABELS: Record<LiveStreamSnapshot['phase'], string> = {
  idle: 'Not connected',
  connecting: 'Connecting',
  live: 'Live',
  reconnecting: 'Reconnecting',
  resync: 'Resync required',
  failed: 'Failed',
};

const PHASE_ICONS: Record<LiveStreamSnapshot['phase'], string> = {
  idle: 'ph-circle',
  connecting: 'ph-arrows-clockwise',
  live: 'ph-broadcast',
  reconnecting: 'ph-arrow-clockwise',
  resync: 'ph-warning-circle',
  failed: 'ph-x-circle',
};

function phaseLabel(stream: LiveStreamSnapshot): string {
  if (stream.phase === 'reconnecting' && stream.attempt > 1) {
    return `Reconnecting (attempt ${stream.attempt})`;
  }
  return PHASE_LABELS[stream.phase];
}

function failureText(failure: string | null): string {
  if (failure === null) {
    return 'Unknown failure';
  }
  if (failure === 'invalid_cursor' || failure === 'cursor_binding_mismatch') {
    return 'Stored stream position no longer matches this service.';
  }
  if (
    failure === LIVE_PAYLOAD_INVALID ||
    failure === LIVE_DRAFT_INVALID ||
    failure === LIVE_STREAM_PROTOCOL ||
    failure === LIVE_STREAM_EVENT_LIMIT ||
    failure === LIVE_CONTRACT_VERSION ||
    failure === LIVE_API_BASE_INVALID ||
    failure === 'interface_event_envelope' ||
    failure === 'interface_event_schema_version' ||
    failure === 'interface_unknown_event_type' ||
    failure === 'network_error'
  ) {
    return failure;
  }
  return liveErrorLabel(failure);
}

function writeErrorText(label: string): string {
  if (label === 'network_error') {
    return 'The product API is not reachable.';
  }
  if (label === LIVE_PAYLOAD_INVALID) {
    return 'Unexpected product API response.';
  }
  if (label === LIVE_CONTRACT_VERSION || label === LIVE_API_BASE_INVALID) {
    return label;
  }
  return liveErrorLabel(label);
}

function approvalErrorText(label: string): string {
  if (label === 'network_error') {
    return 'The product API is not reachable.';
  }
  if (label === LIVE_PAYLOAD_INVALID) {
    return 'Unexpected product API response.';
  }
  if (label === LIVE_CONTRACT_VERSION || label === LIVE_API_BASE_INVALID) {
    return label;
  }
  return liveApprovalDecisionErrorLabel(label);
}

const APPROVAL_PARAMETERS_RENDER_MAX_CHARS = 2000;

/** Read-only bounded rendering of an approval's parameters object (escaped). */
function formatApprovalParameters(parameters: Record<string, unknown>): string {
  let text: string;
  try {
    text = JSON.stringify(parameters, null, 2) ?? '{}';
  } catch {
    return 'Unreadable parameters';
  }
  if (text.length > APPROVAL_PARAMETERS_RENDER_MAX_CHARS) {
    return `${text.slice(0, APPROVAL_PARAMETERS_RENDER_MAX_CHARS)}… (truncated)`;
  }
  return text;
}

const CONTROL_BUTTON_LABELS: Record<LiveControlAction, string> = {
  pause: 'Pause task',
  stop: 'Stop task',
  cancel: 'Cancel task',
  resume: 'Resume task',
};

const CONTROL_ACTION_VERBS: Record<LiveControlAction, string> = {
  pause: 'Pause',
  stop: 'Stop',
  cancel: 'Cancel',
  resume: 'Resume',
};

function parseSteerSteps(
  text: string,
  fromStep: number,
): { ok: true; value: number[] } | { ok: false; message: string } {
  if (text.trim().length === 0) {
    return { ok: true, value: [] };
  }
  const parts = text.split(',');
  if (parts.length > LIVE_STEER_MAX_ITEMS) {
    return {
      ok: false,
      message: `Invalidated steps must contain at most ${LIVE_STEER_MAX_ITEMS} entries.`,
    };
  }
  const steps: number[] = [];
  for (const part of parts) {
    const token = part.trim();
    if (!/^(0|[1-9][0-9]*)$/.test(token)) {
      return {
        ok: false,
        message: `Invalidated steps must be comma-separated whole step numbers between ${fromStep} and ${LIVE_STEP_MAX}.`,
      };
    }
    const value = Number(token);
    if (!Number.isSafeInteger(value) || value < 0 || value > LIVE_STEP_MAX) {
      return {
        ok: false,
        message: `Invalidated steps must be whole step numbers between ${fromStep} and ${LIVE_STEP_MAX}.`,
      };
    }
    if (value < fromStep) {
      return { ok: false, message: `Invalidated steps must be at least from step ${fromStep}.` };
    }
    if (steps.includes(value)) {
      return { ok: false, message: 'Invalidated steps must not repeat a step.' };
    }
    steps.push(value);
  }
  return { ok: true, value: steps };
}

function parseSteerApprovals(
  text: string,
): { ok: true; value: string[] } | { ok: false; message: string } {
  if (text.trim().length === 0) {
    return { ok: true, value: [] };
  }
  const parts = text.split(',');
  if (parts.length > LIVE_STEER_MAX_ITEMS) {
    return {
      ok: false,
      message: `Invalidated approvals must contain at most ${LIVE_STEER_MAX_ITEMS} entries.`,
    };
  }
  const approvals: string[] = [];
  for (const part of parts) {
    const token = part.trim();
    if (!isLiveApprovalToken(token)) {
      return {
        ok: false,
        message:
          'Invalidated approvals must be comma-separated approval ids of 1-64 characters (letters, digits, _, -, ., :).',
      };
    }
    approvals.push(token);
  }
  return { ok: true, value: approvals };
}

interface PendingRouteScopeSet {
  scope: LiveRouteScopeScope;
  scopeRef: string;
  routeMode: LiveRouteScopeMode;
  policy: LiveRouteScopePolicy;
  localOnly: boolean;
  allowedProviders?: string[] | null;
  pinnedProvider?: string | null;
  pinnedModel?: string | null;
  paidFallbackAuthorized?: boolean | null;
  approvalId?: string;
}

interface PendingRouteScopeClear {
  scope: LiveRouteScopeScope;
  scopeRef: string;
  approvalId?: string;
}

interface PendingPinApproval {
  action: 'set' | 'clear';
  scope: LiveRouteScopeScope;
  scopeRef: string;
  pinnedProvider: string | null;
  pinnedModel: string | null;
}

type RouteScopePaidFallbackOption = 'absent' | 'true' | 'false';

type RouteScopeFieldKey =
  | 'set-scope-ref'
  | 'set-allowed-providers'
  | 'set-pinned-provider'
  | 'set-pinned-model'
  | 'set-approval-id'
  | 'clear-scope-ref'
  | 'clear-approval-id';

function parseRouteScopeAllowedProviders(
  text: string,
): { ok: true; value: string[] | undefined } | { ok: false; message: string } {
  if (text.trim().length === 0) {
    return { ok: true, value: undefined };
  }
  const seen: string[] = [];
  for (const part of text.split(',')) {
    const token = part.trim();
    if (token.length === 0) {
      return {
        ok: false,
        message: 'Allowed providers must be comma-separated tokens without empty entries.',
      };
    }
    if (!isLiveRouteScopeToken(token, LIVE_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS)) {
      return {
        ok: false,
        message: `Allowed providers must be comma-separated tokens of 1-${LIVE_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS} characters without spaces.`,
      };
    }
    if (!seen.includes(token)) {
      seen.push(token);
    }
  }
  if (seen.length > LIVE_ROUTE_SCOPE_PROVIDER_LIMIT) {
    return {
      ok: false,
      message: `Allowed providers must contain at most ${LIVE_ROUTE_SCOPE_PROVIDER_LIMIT} unique tokens.`,
    };
  }
  return { ok: true, value: seen };
}

function routeScopeTokenText(value: string | null | undefined): string {
  if (value === undefined) {
    return 'Not sent (omitted)';
  }
  if (value === null) {
    return 'null';
  }
  return value;
}

function routeScopeProvidersText(value: string[] | null | undefined): string {
  if (value === undefined) {
    return 'Not sent (omitted)';
  }
  if (value === null) {
    return 'null';
  }
  return value.length === 0 ? '[]' : value.join(', ');
}

function routeScopeBooleanText(value: boolean | null | undefined): string {
  if (value === undefined) {
    return 'Not sent (omitted)';
  }
  if (value === null) {
    return 'null';
  }
  return value ? 'true' : 'false';
}

export function LiveWorkspace({
  apiBase = '',
  initialProject = '',
  fetchImpl,
  sleepImpl,
  retryDelayMs,
  storage = defaultStorage(),
}: LiveWorkspaceProps) {
  // Every authorized request goes through this, so a session the service no
  // longer accepts ends the view whichever request notices it first.
  const sessionEpochRef = useRef(0);
  // Writes of the current connection whose outcome the view does not know.
  const openWritesRef = useRef(0);
  const unconfirmedWriteRef = useRef(false);
  const endSessionRef = useRef<(label: string) => void>(() => {});
  const sessionFetch = useCallback<typeof fetch>(
    async (input, init) => {
      const epoch = sessionEpochRef.current;
      // Every write is a POST.
      const write = init?.method === 'POST';
      if (write) {
        openWritesRef.current += 1;
      }
      // Unanswered, broken off or failed in the service: it may have applied.
      const settle = (unconfirmed: boolean) => {
        if (write && sessionEpochRef.current === epoch) {
          openWritesRef.current -= 1;
          unconfirmedWriteRef.current ||= unconfirmed;
        }
      };
      let response: Response;
      let text = '';
      try {
        response = await (fetchImpl ?? fetch)(input, init);
        if (write || response.status === 401) {
          text = await response.text();
        }
      } catch (failure) {
        settle(true);
        throw failure;
      }
      // A 401 refuses the request before it has any effect.
      settle(response.status >= 500);
      if (!write && response.status !== 401) {
        return response;
      }
      if (response.status === 401) {
        let label: unknown;
        try {
          label = (JSON.parse(text) as { error?: unknown } | null)?.error;
        } catch {
          label = undefined;
        }
        // A refusal of an earlier connection never ends the current one.
        if (
          (label === 'authentication required' || label === 'session expired or revoked') &&
          sessionEpochRef.current === epoch
        ) {
          endSessionRef.current(label);
        }
      }
      return {
        ok: response.ok,
        status: response.status,
        headers: response.headers,
        body: null,
        text: async () => text,
      } as unknown as Response;
    },
    [fetchImpl],
  );
  const [sessionEnded, setSessionEnded] = useState<{
    label: string;
    writeUnknown: boolean;
  } | null>(null);
  const sessionEndedRef = useRef<HTMLDivElement | null>(null);
  const baseResult = validateLiveApiBase(apiBase);
  const base = baseResult.ok ? baseResult.value : '';
  const [projectInput, setProjectInput] = useState(
    isLiveProjectToken(initialProject) ? initialProject : '',
  );
  const [tokenInput, setTokenInput] = useState('');
  const [deviceName, setDeviceName] = useState('');
  const [csrfToken, setCsrfToken] = useState<string | null>(null);
  const [connectedProject, setConnectedProject] = useState<string | null>(null);
  const [taskList, setTaskList] = useState<LiveTaskList | null>(null);
  const [selectedTaskId, setSelectedTaskId] = useState<string | null>(null);
  const [stream, setStream] = useState<LiveStreamSnapshot>(() => initialLiveStreamState());
  const [streamTaskId, setStreamTaskId] = useState<string | null>(null);
  const [streamRun, setStreamRun] = useState(0);
  const [draft, setDraft] = useState('');
  const [draftLabel, setDraftLabel] = useState<string | null>(null);
  const [cursorLabel, setCursorLabel] = useState<string | null>(null);
  const [cursorState, setCursorState] = useState<'fresh' | 'restored' | 'cleared'>('fresh');
  const [cursorStored, setCursorStored] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [pendingUnpair, setPendingUnpair] = useState(false);
  const [taskIdInput, setTaskIdInput] = useState('');
  const [goalInput, setGoalInput] = useState('');
  const [goalDraftLabel, setGoalDraftLabel] = useState<string | null>(null);
  const [pendingSubmit, setPendingSubmit] = useState<{ taskId: string; goal: string } | null>(null);
  const [writeError, setWriteError] = useState<string | null>(null);
  const [writeStatus, setWriteStatus] = useState<string | null>(null);
  const [writeBusy, setWriteBusy] = useState(false);
  const writeBusyRef = useRef(false);
  const [pendingControl, setPendingControl] = useState<{
    action: LiveControlAction;
    expectedVersion: number;
  } | null>(null);
  const [controlError, setControlError] = useState<string | null>(null);
  const [controlStatus, setControlStatus] = useState<string | null>(null);
  const [controlBusy, setControlBusy] = useState(false);
  const controlBusyRef = useRef(false);
  const controlTriggerRef = useRef<HTMLButtonElement | null>(null);
  const controlFocusReturnRef = useRef<HTMLButtonElement | null>(null);
  const controlConfirmRef = useRef<HTMLButtonElement | null>(null);
  const controlHeadingRef = useRef<HTMLHeadingElement>(null);
  const [steerNote, setSteerNote] = useState('');
  const [steerStepsInput, setSteerStepsInput] = useState('');
  const [steerApprovalsInput, setSteerApprovalsInput] = useState('');
  const [pendingSteer, setPendingSteer] = useState<{
    expectedVersion: number;
    fromStep: number;
    note?: string;
    invalidatedSteps: number[];
    invalidatedApprovals: string[];
  } | null>(null);
  const [steerError, setSteerError] = useState<string | null>(null);
  const [steerNoteInvalid, setSteerNoteInvalid] = useState(false);
  const [steerStepsInvalid, setSteerStepsInvalid] = useState(false);
  const [steerApprovalsInvalid, setSteerApprovalsInvalid] = useState(false);
  const [steerStatus, setSteerStatus] = useState<string | null>(null);
  const [steerBusy, setSteerBusy] = useState(false);
  const steerBusyRef = useRef(false);
  const steerReviewRef = useRef<HTMLButtonElement | null>(null);
  const steerTriggerRef = useRef<HTMLButtonElement | null>(null);
  const steerFocusReturnRef = useRef<HTMLButtonElement | null>(null);
  const steerConfirmRef = useRef<HTMLButtonElement | null>(null);
  const [approvalList, setApprovalList] = useState<LiveApprovalList | null>(null);
  const [pendingApproval, setPendingApproval] = useState<{
    approvalId: string;
    decision: LiveApprovalDecision;
    scopeHash: string;
  } | null>(null);
  const [approvalError, setApprovalError] = useState<string | null>(null);
  const [approvalStatus, setApprovalStatus] = useState<string | null>(null);
  const [approvalLoadBusy, setApprovalLoadBusy] = useState(false);
  const approvalLoadBusyRef = useRef(false);
  const [approvalBusy, setApprovalBusy] = useState(false);
  const approvalBusyRef = useRef(false);
  const approvalTriggerRef = useRef<HTMLButtonElement | null>(null);
  const approvalFocusReturnRef = useRef<HTMLButtonElement | null>(null);
  const approvalConfirmRef = useRef<HTMLButtonElement | null>(null);
  const approvalFallbackRef = useRef<HTMLButtonElement | null>(null);
  const [extensionsList, setExtensionsList] = useState<LiveExtensionsList | null>(null);
  const [extensionsStale, setExtensionsStale] = useState(false);
  const [extensionsError, setExtensionsError] = useState<string | null>(null);
  const [extensionsLoadBusy, setExtensionsLoadBusy] = useState(false);
  const extensionsLoadBusyRef = useRef(false);
  const [routeScopeList, setRouteScopeList] = useState<LiveRouteScopeList | null>(null);
  const [routeScopeError, setRouteScopeError] = useState<string | null>(null);
  const [routeScopeStatus, setRouteScopeStatus] = useState<string | null>(null);
  const [routeScopeInvalidField, setRouteScopeInvalidField] = useState<RouteScopeFieldKey | null>(
    null,
  );
  const [routeScopePendingApprovalId, setRouteScopePendingApprovalId] = useState<string | null>(
    null,
  );
  const [routeScopeLoadBusy, setRouteScopeLoadBusy] = useState(false);
  const routeScopeLoadBusyRef = useRef(false);
  const [routeScopeBusy, setRouteScopeBusy] = useState(false);
  const routeScopeBusyRef = useRef(false);
  const [pendingRouteScopeSet, setPendingRouteScopeSet] = useState<PendingRouteScopeSet | null>(
    null,
  );
  const [pendingRouteScopeClear, setPendingRouteScopeClear] =
    useState<PendingRouteScopeClear | null>(null);
  const [pendingPinApproval, setPendingPinApproval] = useState<PendingPinApproval | null>(null);
  const routeScopeTriggerRef = useRef<HTMLButtonElement | null>(null);
  const routeScopeFocusReturnRef = useRef<HTMLButtonElement | null>(null);
  const routeScopeConfirmRef = useRef<HTMLButtonElement | null>(null);
  const routeScopeFallbackRef = useRef<HTMLButtonElement | null>(null);
  const routeScopeSetTriggerRef = useRef<HTMLButtonElement | null>(null);
  const routeScopeClearTriggerRef = useRef<HTMLButtonElement | null>(null);
  const [routeScopeSetScope, setRouteScopeSetScope] = useState<LiveRouteScopeScope>('project');
  const [routeScopeSetRefInput, setRouteScopeSetRefInput] = useState('');
  const [routeScopeSetMode, setRouteScopeSetMode] = useState<LiveRouteScopeMode>('automatic');
  const [routeScopeSetPolicy, setRouteScopeSetPolicy] = useState<LiveRouteScopePolicy>('standard');
  const [routeScopeSetLocalOnly, setRouteScopeSetLocalOnly] = useState(false);
  const [routeScopeSetAllowedInput, setRouteScopeSetAllowedInput] = useState('');
  const [routeScopeSetPinnedProviderInput, setRouteScopeSetPinnedProviderInput] = useState('');
  const [routeScopeSetPinnedModelInput, setRouteScopeSetPinnedModelInput] = useState('');
  const [routeScopeSetPaidFallback, setRouteScopeSetPaidFallback] =
    useState<RouteScopePaidFallbackOption>('absent');
  const [routeScopeSetApprovalInput, setRouteScopeSetApprovalInput] = useState('');
  const [routeScopeClearScope, setRouteScopeClearScope] = useState<LiveRouteScopeScope>('project');
  const [routeScopeClearRefInput, setRouteScopeClearRefInput] = useState('');
  const [routeScopeClearApprovalInput, setRouteScopeClearApprovalInput] = useState('');
  const [emergencyState, setEmergencyState] = useState<LiveEmergencyStopState | null>(null);
  const [emergencyReport, setEmergencyReport] = useState<LiveEmergencyStopReport | null>(null);
  // Display only (top bar): a failed write may still have changed the server state.
  const [emergencyUnconfirmed, setEmergencyUnconfirmed] = useState(false);
  const [emergencyError, setEmergencyError] = useState<string | null>(null);
  const [emergencyStatus, setEmergencyStatus] = useState<string | null>(null);
  const [emergencyLoadBusy, setEmergencyLoadBusy] = useState(false);
  const emergencyLoadBusyRef = useRef(false);
  const [emergencyBusy, setEmergencyBusy] = useState(false);
  const emergencyBusyRef = useRef(false);
  const [pendingEmergencyActivate, setPendingEmergencyActivate] = useState(false);
  const [pendingEmergencyRelease, setPendingEmergencyRelease] = useState<{
    expectedVersion: number;
    selected: LiveEmergencySelection[];
  } | null>(null);
  const [emergencySelectedKeys, setEmergencySelectedKeys] = useState<string[]>([]);
  const emergencyTriggerRef = useRef<HTMLButtonElement | null>(null);
  const emergencyReleaseTriggerRef = useRef<HTMLButtonElement | null>(null);
  const emergencyFocusReturnRef = useRef<HTMLButtonElement | null>(null);
  const emergencyConfirmRef = useRef<HTMLButtonElement | null>(null);
  const emergencyFallbackRef = useRef<HTMLButtonElement | null>(null);
  const taskListRef = useRef<LiveTaskList | null>(null);

  useEffect(() => {
    taskListRef.current = taskList;
  }, [taskList]);

  const resetWriteState = useCallback(() => {
    openWritesRef.current = 0;
    unconfirmedWriteRef.current = false;
    writeBusyRef.current = false;
    setWriteBusy(false);
    setPendingUnpair(false);
    setTaskIdInput('');
    setGoalInput('');
    setGoalDraftLabel(null);
    setPendingSubmit(null);
    setWriteError(null);
    setWriteStatus(null);
    controlBusyRef.current = false;
    setControlBusy(false);
    setPendingControl(null);
    setControlError(null);
    setControlStatus(null);
    steerBusyRef.current = false;
    setSteerBusy(false);
    setPendingSteer(null);
    setSteerError(null);
    setSteerNoteInvalid(false);
    setSteerStepsInvalid(false);
    setSteerApprovalsInvalid(false);
    setSteerStatus(null);
    setSteerNote('');
    setSteerStepsInput('');
    setSteerApprovalsInput('');
    approvalLoadBusyRef.current = false;
    setApprovalLoadBusy(false);
    approvalBusyRef.current = false;
    setApprovalBusy(false);
    setApprovalList(null);
    setPendingApproval(null);
    setApprovalError(null);
    setApprovalStatus(null);
    extensionsLoadBusyRef.current = false;
    setExtensionsLoadBusy(false);
    setExtensionsList(null);
    setExtensionsStale(false);
    setExtensionsError(null);
    routeScopeLoadBusyRef.current = false;
    setRouteScopeLoadBusy(false);
    routeScopeBusyRef.current = false;
    setRouteScopeBusy(false);
    setRouteScopeList(null);
    setPendingRouteScopeSet(null);
    setPendingRouteScopeClear(null);
    setPendingPinApproval(null);
    setRouteScopePendingApprovalId(null);
    setRouteScopeError(null);
    setRouteScopeInvalidField(null);
    setRouteScopeStatus(null);
    setRouteScopeSetScope('project');
    setRouteScopeSetRefInput('');
    setRouteScopeSetMode('automatic');
    setRouteScopeSetPolicy('standard');
    setRouteScopeSetLocalOnly(false);
    setRouteScopeSetAllowedInput('');
    setRouteScopeSetPinnedProviderInput('');
    setRouteScopeSetPinnedModelInput('');
    setRouteScopeSetPaidFallback('absent');
    setRouteScopeSetApprovalInput('');
    setRouteScopeClearScope('project');
    setRouteScopeClearRefInput('');
    setRouteScopeClearApprovalInput('');
    emergencyLoadBusyRef.current = false;
    setEmergencyLoadBusy(false);
    emergencyBusyRef.current = false;
    setEmergencyBusy(false);
    setEmergencyState(null);
    setEmergencyReport(null);
    setEmergencyUnconfirmed(false);
    setPendingEmergencyActivate(false);
    setPendingEmergencyRelease(null);
    setEmergencySelectedKeys([]);
    setEmergencyError(null);
    setEmergencyStatus(null);
  }, []);

  const systemDark = useMemo(() => prefersDark(), []);
  const template = useMemo(
    () => resolveTheme('relay', resolveAppearance('system', systemDark), null),
    [systemDark],
  );
  const theme = useMemo(() => themeStyle(template), [template]);
  const reducedMotion = useMemo(() => prefersReducedMotion(), []);
  const rootStyle = theme.variables as CSSProperties;

  useEffect(() => {
    const root = document.documentElement;
    root.setAttribute(THEME_ATTRIBUTES.family, theme.family);
    root.setAttribute(THEME_ATTRIBUTES.appearance, theme.appearance);
    root.setAttribute(THEME_ATTRIBUTES.layout, 'workbench');
    root.setAttribute(THEME_ATTRIBUTES.motion, 'expressive');
    root.setAttribute(THEME_ATTRIBUTES.reduceMotion, reducedMotion ? 'true' : 'false');
    return () => {
      root.removeAttribute(THEME_ATTRIBUTES.family);
      root.removeAttribute(THEME_ATTRIBUTES.appearance);
      root.removeAttribute(THEME_ATTRIBUTES.layout);
      root.removeAttribute(THEME_ATTRIBUTES.motion);
      root.removeAttribute(THEME_ATTRIBUTES.reduceMotion);
    };
  }, [reducedMotion, theme.appearance, theme.family]);

  useEffect(() => {
    if (typeof document === 'undefined') {
      return;
    }
    const previous = document.title;
    document.title = 'ImpKeeper | Workbench live';
    return () => {
      document.title = previous;
    };
  }, []);

  const loadTasks = useCallback(
    async (project: string): Promise<LiveTaskList | null> => {
      setBusy(true);
      const epoch = sessionEpochRef.current;
      const result = await fetchLiveTaskList({
        apiBase: base,
        projectId: project,
        fetchImpl: sessionFetch,
      });
      if (sessionEpochRef.current !== epoch) {
        return null;
      }
      setBusy(false);
      if (!result.ok) {
        setTaskList(null);
        setSelectedTaskId(null);
        setError(failureText(result.label));
        return null;
      }
      setTaskList(result.value);
      setError(null);
      setSelectedTaskId((current) => {
        if (current !== null && result.value.tasks.some((task) => task.task_id === current)) {
          return current;
        }
        return result.value.tasks[0]?.task_id ?? null;
      });
      return result.value;
    },
    [base, sessionFetch],
  );

  const connect = async () => {
    if (!baseResult.ok) {
      setError(baseResult.label);
      return;
    }
    if (!isLiveProjectToken(projectInput)) {
      setError('Enter a project id of 1-64 letters, digits, underscores or hyphens.');
      return;
    }
    sessionEpochRef.current += 1;
    setBusy(true);
    setError(null);
    setSessionEnded(null);
    // Without a token, reuse the pairing this browser already has.
    if (tokenInput === '') {
      const paired = await fetchLivePairedSession({ apiBase: base, fetchImpl });
      setBusy(false);
      // An empty token never enrolls: say why the pairing could not be used.
      if (!paired.ok) {
        const status = paired.failureStatus;
        setError(
          paired.label === 'network_error'
            ? 'The product API is not reachable.'
            : status === 204 || status === 401
              ? 'This browser has no active pairing. Enter an enrollment token; only a paired browser may leave it blank.'
              : status === 429
                ? liveErrorLabel('too many authentication failures')
                : status !== undefined && status >= 500
                  ? 'The product API is unavailable. Try again later.'
                  : 'Unexpected product API response.',
        );
      } else if (!paired.value.projects.includes(projectInput)) {
        setError('This paired browser has no access to that project. Check the project id.');
      } else {
        await openSession(paired.value, projectInput);
      }
      return;
    }
    const enrolled = await enrollLiveDevice({
      apiBase: base,
      enrollmentToken: tokenInput,
      deviceName: deviceName.trim(),
      fetchImpl,
    });
    setBusy(false);
    if (!enrolled.ok) {
      setError(
        enrolled.label === 'network_error'
          ? 'The product API is not reachable.'
          : enrolled.label === LIVE_PAYLOAD_INVALID
            ? 'Unexpected product API response.'
            : liveErrorLabel(enrolled.label),
      );
      return;
    }
    setTokenInput('');
    await openSession(enrolled.value, projectInput);
  };

  const openSession = async (
    session: { session_id: string; csrf_token: string },
    project: string,
  ) => {
    setSessionId(session.session_id);
    setCsrfToken(session.csrf_token);
    setConnectedProject(project);
    setTaskList(null);
    setSelectedTaskId(null);
    resetWriteState();
    const storedGoal = readLiveGoalDraft(storage, project);
    if (storedGoal.ok) {
      setGoalInput(storedGoal.value);
      setGoalDraftLabel(null);
    } else {
      setGoalInput('');
      setGoalDraftLabel(storedGoal.label);
    }
    await loadTasks(project);
  };

  // A paired browser connects by itself after a reload; anything else keeps the
  // connect form.
  const resumedRef = useRef(false);
  useEffect(() => {
    if (resumedRef.current || !baseResult.ok) {
      return;
    }
    resumedRef.current = true;
    const epoch = sessionEpochRef.current;
    void fetchLivePairedSession({ apiBase: base, fetchImpl }).then((paired) => {
      if (!paired.ok || sessionEpochRef.current !== epoch) {
        return;
      }
      const project = paired.value.projects.includes(projectInput)
        ? projectInput
        : paired.value.projects[0];
      if (project !== undefined && isLiveProjectToken(project)) {
        setProjectInput(project);
        void openSession(paired.value, project);
      }
    });
  });

  const unpair = async () => {
    if (csrfToken === null || sessionId === null) {
      return;
    }
    const epoch = sessionEpochRef.current;
    const result = await revokeLiveSession({
      apiBase: base,
      sessionId,
      csrfToken,
      fetchImpl,
    });
    if (sessionEpochRef.current !== epoch) {
      return;
    }
    if (!result.ok) {
      setPendingUnpair(false);
      setError(
        'Unpairing was not confirmed. Reload the page to check whether this device is still paired.',
      );
      return;
    }
    disconnect();
  };

  const disconnect = () => {
    let draftError: string | null = null;
    if (connectedProject !== null) {
      const cleared = writeLiveGoalDraft(storage, connectedProject, '');
      if (!cleared.ok) {
        draftError = `Goal draft storage rejected: ${cleared.label}`;
      }
    }
    dropSession(draftError);
  };

  // Forgets everything held for the current session; stored drafts stay.
  const dropSession = (nextError: string | null) => {
    sessionEpochRef.current += 1;
    setBusy(false);
    setCsrfToken(null);
    setConnectedProject(null);
    setTaskList(null);
    setSelectedTaskId(null);
    setStream(initialLiveStreamState());
    setStreamTaskId(null);
    setCursorLabel(null);
    setCursorState('fresh');
    setCursorStored(false);
    setDraft('');
    setDraftLabel(null);
    setError(nextError);
    resetWriteState();
  };

  useEffect(() => {
    endSessionRef.current = (label) => {
      if (connectedProject !== null && selectedTaskId !== null) {
        clearLiveCursor(storage, connectedProject, selectedTaskId);
      }
      // Read before the drop forgets it.
      const writeUnknown = openWritesRef.current > 0 || unconfirmedWriteRef.current;
      dropSession(null);
      setSessionEnded({ label: liveErrorLabel(label), writeUnknown });
    };
  });

  useEffect(() => {
    if (sessionEnded !== null) {
      sessionEndedRef.current?.focus();
    }
  }, [sessionEnded]);

  const reviewSubmit = () => {
    if (!isLiveTaskToken(taskIdInput)) {
      setPendingSubmit(null);
      setWriteError('Enter a task id of 1-64 letters, digits, underscores or hyphens.');
      return;
    }
    if (goalInput.trim().length === 0) {
      setPendingSubmit(null);
      setWriteError(
        `Enter a goal of 1-${LIVE_GOAL_MAX_CHARS} characters without control characters.`,
      );
      return;
    }
    if (Array.from(goalInput).length > LIVE_GOAL_MAX_CHARS) {
      setPendingSubmit(null);
      setWriteError(`Goal must be 1-${LIVE_GOAL_MAX_CHARS} characters.`);
      return;
    }
    if (!isLiveGoal(goalInput)) {
      setPendingSubmit(null);
      setWriteError('Goal must not contain control characters or line/paragraph separators.');
      return;
    }
    setWriteError(null);
    setWriteStatus(null);
    setPendingSubmit({ taskId: taskIdInput, goal: goalInput });
  };

  const confirmSubmit = async () => {
    if (
      csrfToken === null ||
      connectedProject === null ||
      pendingSubmit === null ||
      writeBusyRef.current
    ) {
      return;
    }
    const project = connectedProject;
    const epoch = sessionEpochRef.current;
    const taskId = pendingSubmit.taskId;
    const goal = pendingSubmit.goal;
    writeBusyRef.current = true;
    setWriteBusy(true);
    setWriteError(null);
    setWriteStatus(null);
    const result = await submitLiveTask({
      apiBase: base,
      projectId: project,
      taskId,
      goal,
      csrfToken,
      fetchImpl: sessionFetch,
    });
    if (sessionEpochRef.current !== epoch) {
      return;
    }
    writeBusyRef.current = false;
    setWriteBusy(false);
    setPendingSubmit(null);
    if (!result.ok) {
      setWriteError(writeErrorText(result.label));
      return;
    }
    const created = result.value;
    setTaskIdInput('');
    setGoalInput('');
    const cleared = writeLiveGoalDraft(storage, project, '');
    setGoalDraftLabel(cleared.ok ? null : cleared.label);
    const current = taskListRef.current;
    if (current === null || current.project_id !== project) {
      // The list was never loaded or belongs to another scope: refresh it
      // authoritatively instead of inventing a truncated view.
      const refreshed = await loadTasks(project);
      if (sessionEpochRef.current !== epoch) {
        return;
      }
      if (refreshed !== null && refreshed.tasks.some((task) => task.task_id === created.task_id)) {
        setSelectedTaskId(created.task_id);
        setWriteStatus(`Task ${created.task_id} submitted (${created.status}).`);
      } else {
        setWriteStatus(
          `Task ${created.task_id} submitted (${created.status}); reload the task list to view it.`,
        );
      }
      return;
    }
    const merged = mergeLiveTask(current, created);
    setTaskList(merged);
    if (merged.tasks.some((task) => task.task_id === created.task_id)) {
      setSelectedTaskId(created.task_id);
      setWriteStatus(`Task ${created.task_id} submitted (${created.status}).`);
    } else {
      setWriteStatus(
        `Task ${created.task_id} submitted (${created.status}); it lies beyond the 256-entry list window.`,
      );
    }
  };

  useEffect(() => {
    if (csrfToken === null || connectedProject === null || selectedTaskId === null) {
      return;
    }
    const project = connectedProject;
    const taskId = selectedTaskId;
    const controller = new AbortController();
    let active = true;
    const epoch = sessionEpochRef.current;
    const stored = readLiveCursor(storage, project, taskId);
    const restored = stored.ok ? stored.value : null;
    let persisted = restored;
    setStreamTaskId(taskId);
    setStream(
      restored === null
        ? initialLiveStreamState()
        : { ...initialLiveStreamState(), cursor: restored },
    );
    setCursorLabel(stored.ok ? null : stored.label);
    setCursorState(restored !== null ? 'restored' : 'fresh');
    setCursorStored(restored !== null);
    const persistCursor = (cursor: string | null) => {
      if (cursor === null || persisted === cursor) {
        return;
      }
      const written = writeLiveCursor(storage, project, taskId, cursor);
      if (written.ok) {
        persisted = cursor;
        setCursorStored(true);
      } else {
        setCursorStored(false);
      }
      setCursorLabel(written.ok ? null : written.label);
    };
    const clearStoredCursor = () => {
      const cleared = clearLiveCursor(storage, project, taskId);
      if (cleared.ok) {
        persisted = null;
        setCursorLabel(null);
        setCursorState('cleared');
        setCursorStored(false);
      } else {
        setCursorLabel(cleared.label);
      }
    };
    void runLiveTaskStream({
      apiBase: base,
      projectId: project,
      taskId,
      csrfToken,
      cursor: restored,
      fetchImpl: sessionFetch,
      sleepImpl,
      retryDelayMs,
      signal: controller.signal,
      onState: (next) => {
        // The session can end before this effect is cleaned up.
        if (!active || sessionEpochRef.current !== epoch) {
          return;
        }
        setStreamTaskId(taskId);
        setStream(next);
        if (next.phase === 'resync' || next.phase === 'failed') {
          // The retention floor moved, the stored cursor was rejected or the
          // stream stopped on a terminal refusal: never resume from it again.
          clearStoredCursor();
          return;
        }
        if (next.phase === 'live' || next.phase === 'reconnecting') {
          persistCursor(next.cursor);
        }
      },
    });
    return () => {
      active = false;
      controller.abort();
    };
  }, [
    base,
    connectedProject,
    csrfToken,
    retryDelayMs,
    selectedTaskId,
    sessionFetch,
    sleepImpl,
    storage,
    streamRun,
  ]);

  useEffect(() => {
    if (connectedProject === null || selectedTaskId === null) {
      setDraft('');
      setDraftLabel(null);
      return;
    }
    const stored = readLiveDraft(storage, connectedProject, selectedTaskId);
    if (stored.ok) {
      setDraft(stored.value);
      setDraftLabel(null);
    } else {
      setDraft('');
      setDraftLabel(stored.label);
    }
  }, [connectedProject, selectedTaskId, storage]);

  const changeDraft = (text: string) => {
    setDraft(text);
    if (connectedProject === null || selectedTaskId === null) {
      return;
    }
    const written = writeLiveDraft(storage, connectedProject, selectedTaskId, text);
    setDraftLabel(written.ok ? null : written.label);
  };

  const changeGoal = (text: string) => {
    setGoalInput(text);
    if (connectedProject === null) {
      return;
    }
    const written = writeLiveGoalDraft(storage, connectedProject, text);
    setGoalDraftLabel(written.ok ? null : written.label);
  };

  const restartStream = () => {
    setStream(initialLiveStreamState());
    setStreamTaskId(selectedTaskId);
    setStreamRun((value) => value + 1);
  };
  const activeStream = streamTaskId === selectedTaskId ? stream : initialLiveStreamState();

  useEffect(() => {
    controlFocusReturnRef.current = null;
    setPendingControl(null);
    setControlError(null);
    setControlStatus(null);
  }, [connectedProject, selectedTaskId]);

  useEffect(() => {
    if (pendingControl !== null) {
      controlFocusReturnRef.current = controlTriggerRef.current;
      controlConfirmRef.current?.focus();
      return;
    }
    const previous = controlFocusReturnRef.current;
    controlFocusReturnRef.current = null;
    // The pause button leaves the view once the task is paused.
    if (previous !== null && !previous.isConnected) {
      controlHeadingRef.current?.focus();
      return;
    }
    previous?.focus();
  }, [pendingControl]);

  useEffect(() => {
    steerFocusReturnRef.current = null;
    setPendingSteer(null);
    setSteerError(null);
    setSteerNoteInvalid(false);
    setSteerStepsInvalid(false);
    setSteerApprovalsInvalid(false);
    setSteerStatus(null);
    setSteerNote('');
    setSteerStepsInput('');
    setSteerApprovalsInput('');
  }, [connectedProject, selectedTaskId]);

  useEffect(() => {
    if (pendingSteer !== null) {
      steerFocusReturnRef.current = steerTriggerRef.current;
      steerConfirmRef.current?.focus();
      return;
    }
    const previous = steerFocusReturnRef.current;
    steerFocusReturnRef.current = null;
    previous?.focus();
  }, [pendingSteer]);

  useEffect(() => {
    approvalFocusReturnRef.current = null;
    setPendingApproval(null);
    setApprovalError(null);
    setApprovalStatus(null);
  }, [connectedProject]);

  useEffect(() => {
    if (pendingApproval === null) {
      return;
    }
    const present =
      approvalList?.approvals.some((entry) => entry.approval_id === pendingApproval.approvalId) ??
      false;
    if (!present) {
      setPendingApproval(null);
    }
  }, [approvalList, pendingApproval]);

  useEffect(() => {
    if (pendingApproval !== null) {
      approvalFocusReturnRef.current = approvalTriggerRef.current;
      approvalConfirmRef.current?.focus();
      return;
    }
    const previous = approvalFocusReturnRef.current;
    approvalFocusReturnRef.current = null;
    if (previous === null) {
      return;
    }
    // A successful decision removes the trigger row in the same update, so the
    // stored trigger can already be detached: fall back to the stable
    // `Load pending approvals` control instead of dropping focus to the body.
    if (previous.isConnected) {
      previous.focus();
      return;
    }
    approvalFallbackRef.current?.focus();
  }, [pendingApproval]);

  useEffect(() => {
    // A reload can remove the row whose Approve/Deny trigger held focus after
    // the gate closed; recover focus only when the removal dropped it to the
    // body (an explicit focus elsewhere is never stolen).
    const trigger = approvalTriggerRef.current;
    if (trigger === null || trigger.isConnected) {
      return;
    }
    approvalTriggerRef.current = null;
    const active = typeof document === 'undefined' ? null : document.activeElement;
    if (active === null || active === document.body) {
      approvalFallbackRef.current?.focus();
    }
  }, [approvalList]);

  useEffect(() => {
    routeScopeFocusReturnRef.current = null;
    setPendingRouteScopeSet(null);
    setPendingRouteScopeClear(null);
    setPendingPinApproval(null);
    setRouteScopeError(null);
    setRouteScopeStatus(null);
  }, [connectedProject]);

  const routeScopeGateKey =
    pendingRouteScopeSet !== null
      ? 'set'
      : pendingRouteScopeClear !== null
        ? 'clear'
        : pendingPinApproval !== null
          ? 'pin'
          : null;

  useEffect(() => {
    if (routeScopeGateKey !== null) {
      routeScopeFocusReturnRef.current = routeScopeTriggerRef.current;
      routeScopeConfirmRef.current?.focus();
      return;
    }
    const previous = routeScopeFocusReturnRef.current;
    routeScopeFocusReturnRef.current = null;
    if (previous === null) {
      return;
    }
    if (previous.isConnected) {
      previous.focus();
      return;
    }
    routeScopeFallbackRef.current?.focus();
  }, [routeScopeGateKey]);

  const events = activeStream.events;
  const groups = useMemo(() => groupActivity(events.map((frame) => frame.event)), [events]);
  const entries = useMemo(() => liveEntries(events.map((frame) => frame.event)), [events]);
  const selectedTask = taskList?.tasks.find((task) => task.task_id === selectedTaskId) ?? null;

  const reviewControl = (action: LiveControlAction) => {
    if (selectedTask === null || connectedProject === null || controlBusyRef.current) {
      return;
    }
    setControlError(null);
    setControlStatus(null);
    setPendingControl({ action, expectedVersion: selectedTask.version });
  };

  const closeControlConfirm = () => {
    if (controlBusyRef.current) {
      return;
    }
    setPendingControl(null);
    setControlError(null);
  };

  const confirmControl = async () => {
    if (
      csrfToken === null ||
      connectedProject === null ||
      selectedTaskId === null ||
      pendingControl === null ||
      controlBusyRef.current
    ) {
      return;
    }
    const project = connectedProject;
    const taskId = selectedTaskId;
    const epoch = sessionEpochRef.current;
    const { action, expectedVersion } = pendingControl;
    controlBusyRef.current = true;
    setControlBusy(true);
    setControlError(null);
    setControlStatus(null);
    const result = await controlLiveTask({
      apiBase: base,
      projectId: project,
      taskId,
      action,
      expectedVersion,
      csrfToken,
      fetchImpl: sessionFetch,
    });
    // Only the request of the current connection epoch clears the busy state:
    // disconnect/reconnect already reset it (resetWriteState), so a stale
    // completion can never clear a newer in-flight control request.
    if (sessionEpochRef.current !== epoch) {
      return;
    }
    controlBusyRef.current = false;
    setControlBusy(false);
    setPendingControl(null);
    if (!result.ok) {
      setControlError(writeErrorText(result.label));
      return;
    }
    const updated = result.value;
    const current = taskListRef.current;
    if (current === null || current.project_id !== project) {
      setControlStatus(
        `Task ${updated.task_id} ${action} accepted (${updated.status}, version ${updated.version}).`,
      );
      return;
    }
    const merged = mergeLiveTask(current, updated);
    setTaskList(merged);
    if (merged.tasks.some((task) => task.task_id === updated.task_id)) {
      setSelectedTaskId(updated.task_id);
      setControlStatus(
        `Task ${updated.task_id} ${action} accepted (${updated.status}, version ${updated.version}).`,
      );
    } else {
      // Defensive, mirroring the submission path: mergeLiveTask re-inserts the
      // selected task id, so a selected control target stays inside the
      // 256-entry window.
      setControlStatus(
        `Task ${updated.task_id} ${action} accepted (${updated.status}); it lies beyond the 256-entry list window.`,
      );
    }
  };

  const reviewSteer = () => {
    if (selectedTask === null || connectedProject === null || steerBusyRef.current) {
      return;
    }
    setSteerNoteInvalid(false);
    setSteerStepsInvalid(false);
    setSteerApprovalsInvalid(false);
    const fail = (message: string, field: 'note' | 'steps' | 'approvals' | null) => {
      setPendingSteer(null);
      setSteerStatus(null);
      setSteerNoteInvalid(field === 'note');
      setSteerStepsInvalid(field === 'steps');
      setSteerApprovalsInvalid(field === 'approvals');
      setSteerError(message);
    };
    if (Array.from(steerNote).length > LIVE_NOTE_MAX_CHARS) {
      fail(`Steering note must be 1-${LIVE_NOTE_MAX_CHARS} characters.`, 'note');
      return;
    }
    if (steerNote.length > 0 && !isLiveSteerNote(steerNote)) {
      fail('Steering note must not contain control characters or unpaired surrogates.', 'note');
      return;
    }
    const steps = parseSteerSteps(steerStepsInput, selectedTask.step);
    if (!steps.ok) {
      fail(steps.message, 'steps');
      return;
    }
    const approvals = parseSteerApprovals(steerApprovalsInput);
    if (!approvals.ok) {
      fail(approvals.message, 'approvals');
      return;
    }
    const note = steerNote.length > 0 ? steerNote : undefined;
    if (steps.value.length === 0 && approvals.value.length === 0 && note === undefined) {
      fail('Enter a steering note, an invalidated step or an invalidated approval.', null);
      return;
    }
    setSteerError(null);
    setSteerStatus(null);
    setPendingSteer({
      expectedVersion: selectedTask.version,
      fromStep: selectedTask.step,
      note,
      invalidatedSteps: steps.value,
      invalidatedApprovals: approvals.value,
    });
  };

  const closeSteerConfirm = () => {
    if (steerBusyRef.current) {
      return;
    }
    setPendingSteer(null);
    setSteerError(null);
    setSteerNoteInvalid(false);
    setSteerStepsInvalid(false);
    setSteerApprovalsInvalid(false);
  };

  const confirmSteer = async () => {
    if (
      csrfToken === null ||
      connectedProject === null ||
      selectedTaskId === null ||
      pendingSteer === null ||
      steerBusyRef.current
    ) {
      return;
    }
    const project = connectedProject;
    const taskId = selectedTaskId;
    const epoch = sessionEpochRef.current;
    const { expectedVersion, fromStep, note, invalidatedSteps, invalidatedApprovals } =
      pendingSteer;
    steerBusyRef.current = true;
    setSteerBusy(true);
    setSteerError(null);
    setSteerNoteInvalid(false);
    setSteerStepsInvalid(false);
    setSteerApprovalsInvalid(false);
    setSteerStatus(null);
    const result = await steerLiveTask({
      apiBase: base,
      projectId: project,
      taskId,
      expectedVersion,
      fromStep,
      note,
      invalidatedSteps,
      invalidatedApprovals,
      csrfToken,
      fetchImpl: sessionFetch,
    });
    // Only the request of the current connection epoch clears the busy state:
    // disconnect/reconnect already reset it (resetWriteState), so a stale
    // completion can never clear a newer in-flight steering request.
    if (sessionEpochRef.current !== epoch) {
      return;
    }
    steerBusyRef.current = false;
    setSteerBusy(false);
    setPendingSteer(null);
    if (!result.ok) {
      setSteerError(writeErrorText(result.label));
      return;
    }
    const updated = result.value;
    setSteerNote('');
    setSteerStepsInput('');
    setSteerApprovalsInput('');
    const current = taskListRef.current;
    if (current === null || current.project_id !== project) {
      setSteerStatus(
        `Task ${updated.task_id} steered (${updated.status}, version ${updated.version}).`,
      );
      return;
    }
    const merged = mergeLiveTask(current, updated);
    setTaskList(merged);
    if (merged.tasks.some((task) => task.task_id === updated.task_id)) {
      setSelectedTaskId(updated.task_id);
      setSteerStatus(
        `Task ${updated.task_id} steered (${updated.status}, version ${updated.version}).`,
      );
    } else {
      // Defensive, mirroring the control path: mergeLiveTask re-inserts the
      // selected task id, so a selected steering target stays inside the
      // 256-entry window.
      setSteerStatus(
        `Task ${updated.task_id} steered (${updated.status}); it lies beyond the 256-entry list window.`,
      );
    }
  };

  const loadApprovals = async () => {
    if (csrfToken === null || connectedProject === null || approvalLoadBusyRef.current) {
      return;
    }
    const project = connectedProject;
    const epoch = sessionEpochRef.current;
    approvalLoadBusyRef.current = true;
    setApprovalLoadBusy(true);
    setPendingApproval(null);
    setApprovalError(null);
    setApprovalStatus(null);
    const result = await listLiveApprovals({
      apiBase: base,
      projectId: project,
      fetchImpl: sessionFetch,
    });
    if (sessionEpochRef.current !== epoch) {
      return;
    }
    approvalLoadBusyRef.current = false;
    setApprovalLoadBusy(false);
    if (!result.ok) {
      setApprovalError(approvalErrorText(result.label));
      return;
    }
    setApprovalList(result.value);
  };

  const loadExtensions = async () => {
    if (connectedProject === null || extensionsLoadBusyRef.current) {
      return;
    }
    const project = connectedProject;
    const epoch = sessionEpochRef.current;
    const hadList = extensionsList !== null && extensionsList.extensions.length > 0;
    extensionsLoadBusyRef.current = true;
    setExtensionsLoadBusy(true);
    setExtensionsError(null);
    const result = await listLiveExtensions({
      apiBase: base,
      projectId: project,
      fetchImpl: sessionFetch,
    });
    if (sessionEpochRef.current !== epoch) {
      return;
    }
    extensionsLoadBusyRef.current = false;
    setExtensionsLoadBusy(false);
    if (!result.ok) {
      setExtensionsError(writeErrorText(result.label));
      if (hadList) {
        setExtensionsStale(true);
      }
      return;
    }
    setExtensionsList(result.value);
    setExtensionsStale(false);
  };

  const reviewApproval = (approval: LiveApprovalSummary, decision: LiveApprovalDecision) => {
    if (connectedProject === null || approvalBusyRef.current) {
      return;
    }
    setApprovalError(null);
    setApprovalStatus(null);
    setPendingApproval({
      approvalId: approval.approval_id,
      decision,
      scopeHash: approval.scope_hash,
    });
  };

  const closeApprovalConfirm = () => {
    if (approvalBusyRef.current) {
      return;
    }
    setPendingApproval(null);
    setApprovalError(null);
  };

  const confirmApproval = async () => {
    if (
      csrfToken === null ||
      connectedProject === null ||
      pendingApproval === null ||
      approvalBusyRef.current
    ) {
      return;
    }
    const project = connectedProject;
    const epoch = sessionEpochRef.current;
    const { approvalId, decision, scopeHash } = pendingApproval;
    approvalBusyRef.current = true;
    setApprovalBusy(true);
    setApprovalError(null);
    setApprovalStatus(null);
    const result = await decideLiveApproval({
      apiBase: base,
      projectId: project,
      approvalId,
      decision,
      expectedScopeHash: scopeHash,
      csrfToken,
      fetchImpl: sessionFetch,
    });
    // Only the request of the current connection epoch clears the busy state:
    // disconnect/reconnect already reset it (resetWriteState), so a stale
    // completion can never clear a newer in-flight approval decision.
    if (sessionEpochRef.current !== epoch) {
      return;
    }
    approvalBusyRef.current = false;
    setApprovalBusy(false);
    setPendingApproval(null);
    if (!result.ok) {
      setApprovalError(approvalErrorText(result.label));
      return;
    }
    const decided = result.value;
    setApprovalList((current) =>
      current === null || current.project_id !== project
        ? current
        : {
            ...current,
            approvals: current.approvals.filter(
              (entry) => entry.approval_id !== decided.approval_id,
            ),
          },
    );
    setApprovalStatus(`Approval ${decided.approval_id} ${decided.status}.`);
  };

  const loadRouteScope = async () => {
    if (
      csrfToken === null ||
      connectedProject === null ||
      routeScopeLoadBusyRef.current ||
      routeScopeBusyRef.current
    ) {
      return;
    }
    const project = connectedProject;
    const epoch = sessionEpochRef.current;
    routeScopeLoadBusyRef.current = true;
    setRouteScopeLoadBusy(true);
    setPendingRouteScopeSet(null);
    setPendingRouteScopeClear(null);
    setPendingPinApproval(null);
    setRouteScopeError(null);
    setRouteScopeInvalidField(null);
    setRouteScopeStatus(null);
    const result = await listLiveRouteScope({
      apiBase: base,
      projectId: project,
      fetchImpl: sessionFetch,
    });
    if (sessionEpochRef.current !== epoch) {
      return;
    }
    routeScopeLoadBusyRef.current = false;
    setRouteScopeLoadBusy(false);
    if (!result.ok) {
      setRouteScopeError(writeErrorText(result.label));
      return;
    }
    setRouteScopePendingApprovalId(null);
    setRouteScopeList(result.value);
  };

  const routeScopeRefError = (
    scope: LiveRouteScopeScope,
    scopeRef: string,
    project: string,
  ): string | null => {
    if (!(LIVE_ROUTE_SCOPES as readonly string[]).includes(scope)) {
      return 'Select a valid route-scope scope.';
    }
    if (!isLiveRouteScopeToken(scopeRef, LIVE_ROUTE_SCOPE_REF_CHARS)) {
      return `Scope reference must be 1-${LIVE_ROUTE_SCOPE_REF_CHARS} characters of letters, digits, underscores, hyphens, dots or colons.`;
    }
    if (scope === 'project' && scopeRef !== project) {
      return 'Project scope requires the scope reference to equal the connected project.';
    }
    return null;
  };

  const reviewRouteScopeSet = () => {
    if (connectedProject === null || routeScopeBusyRef.current) {
      return;
    }
    const scopeError = routeScopeRefError(
      routeScopeSetScope,
      routeScopeSetRefInput,
      connectedProject,
    );
    if (scopeError !== null) {
      setPendingRouteScopeSet(null);
      setPendingRouteScopeClear(null);
      setPendingPinApproval(null);
      setRouteScopeStatus(null);
      setRouteScopeInvalidField('set-scope-ref');
      setRouteScopeError(scopeError);
      return;
    }
    if (!(LIVE_ROUTE_MODES as readonly string[]).includes(routeScopeSetMode)) {
      setPendingRouteScopeSet(null);
      setRouteScopeStatus(null);
      setRouteScopeInvalidField(null);
      setRouteScopeError('Select a valid route mode.');
      return;
    }
    if (!(LIVE_ROUTE_POLICIES as readonly string[]).includes(routeScopeSetPolicy)) {
      setPendingRouteScopeSet(null);
      setRouteScopeStatus(null);
      setRouteScopeInvalidField(null);
      setRouteScopeError('Select a valid route policy.');
      return;
    }
    const allowed = parseRouteScopeAllowedProviders(routeScopeSetAllowedInput);
    if (!allowed.ok) {
      setPendingRouteScopeSet(null);
      setRouteScopeStatus(null);
      setRouteScopeInvalidField('set-allowed-providers');
      setRouteScopeError(allowed.message);
      return;
    }
    let pinnedProvider: string | undefined;
    if (routeScopeSetPinnedProviderInput.length > 0) {
      if (
        !isLiveRouteScopeToken(
          routeScopeSetPinnedProviderInput,
          LIVE_ROUTE_SCOPE_PIN_PROVIDER_CHARS,
        )
      ) {
        setPendingRouteScopeSet(null);
        setRouteScopeStatus(null);
        setRouteScopeInvalidField('set-pinned-provider');
        setRouteScopeError(
          `Pinned provider must be 1-${LIVE_ROUTE_SCOPE_PIN_PROVIDER_CHARS} characters of letters, digits, underscores, hyphens, dots or colons.`,
        );
        return;
      }
      pinnedProvider = routeScopeSetPinnedProviderInput;
    }
    let pinnedModel: string | undefined;
    if (routeScopeSetPinnedModelInput.length > 0) {
      if (!isLiveRouteScopeToken(routeScopeSetPinnedModelInput, LIVE_ROUTE_SCOPE_PIN_MODEL_CHARS)) {
        setPendingRouteScopeSet(null);
        setRouteScopeStatus(null);
        setRouteScopeInvalidField('set-pinned-model');
        setRouteScopeError(
          `Pinned model must be 1-${LIVE_ROUTE_SCOPE_PIN_MODEL_CHARS} characters of letters, digits, underscores, hyphens, dots or colons.`,
        );
        return;
      }
      pinnedModel = routeScopeSetPinnedModelInput;
    }
    let approvalId: string | undefined;
    if (routeScopeSetApprovalInput.length > 0) {
      if (!isLiveRouteScopeToken(routeScopeSetApprovalInput, LIVE_PIN_APPROVAL_ID_CHARS)) {
        setPendingRouteScopeSet(null);
        setRouteScopeStatus(null);
        setRouteScopeInvalidField('set-approval-id');
        setRouteScopeError(
          `Approval id must be 1-${LIVE_PIN_APPROVAL_ID_CHARS} characters of letters, digits, underscores, hyphens, dots or colons.`,
        );
        return;
      }
      approvalId = routeScopeSetApprovalInput;
    }
    const paidFallbackAuthorized =
      routeScopeSetPaidFallback === 'true'
        ? true
        : routeScopeSetPaidFallback === 'false'
          ? false
          : undefined;
    setRouteScopeError(null);
    setRouteScopeInvalidField(null);
    setRouteScopeStatus(null);
    setPendingRouteScopeClear(null);
    setPendingPinApproval(null);
    setPendingRouteScopeSet({
      scope: routeScopeSetScope,
      scopeRef: routeScopeSetRefInput,
      routeMode: routeScopeSetMode,
      policy: routeScopeSetPolicy,
      localOnly: routeScopeSetLocalOnly,
      allowedProviders: allowed.value,
      pinnedProvider,
      pinnedModel,
      paidFallbackAuthorized,
      approvalId,
    });
  };

  const reviewRouteScopeClear = () => {
    if (connectedProject === null || routeScopeBusyRef.current) {
      return;
    }
    const scopeError = routeScopeRefError(
      routeScopeClearScope,
      routeScopeClearRefInput,
      connectedProject,
    );
    if (scopeError !== null) {
      setPendingRouteScopeClear(null);
      setPendingRouteScopeSet(null);
      setPendingPinApproval(null);
      setRouteScopeStatus(null);
      setRouteScopeInvalidField('clear-scope-ref');
      setRouteScopeError(scopeError);
      return;
    }
    let approvalId: string | undefined;
    if (routeScopeClearApprovalInput.length > 0) {
      if (!isLiveRouteScopeToken(routeScopeClearApprovalInput, LIVE_PIN_APPROVAL_ID_CHARS)) {
        setPendingRouteScopeClear(null);
        setRouteScopeStatus(null);
        setRouteScopeInvalidField('clear-approval-id');
        setRouteScopeError(
          `Approval id must be 1-${LIVE_PIN_APPROVAL_ID_CHARS} characters of letters, digits, underscores, hyphens, dots or colons.`,
        );
        return;
      }
      approvalId = routeScopeClearApprovalInput;
    }
    setRouteScopeError(null);
    setRouteScopeInvalidField(null);
    setRouteScopeStatus(null);
    setPendingRouteScopeSet(null);
    setPendingPinApproval(null);
    setPendingRouteScopeClear({
      scope: routeScopeClearScope,
      scopeRef: routeScopeClearRefInput,
      approvalId,
    });
  };

  const reviewPinApproval = (source: 'set' | 'clear') => {
    if (connectedProject === null || routeScopeBusyRef.current) {
      return;
    }
    const scope = source === 'set' ? routeScopeSetScope : routeScopeClearScope;
    const scopeRef = source === 'set' ? routeScopeSetRefInput : routeScopeClearRefInput;
    const scopeError = routeScopeRefError(scope, scopeRef, connectedProject);
    if (scopeError !== null) {
      setPendingPinApproval(null);
      setRouteScopeStatus(null);
      setRouteScopeInvalidField(source === 'set' ? 'set-scope-ref' : 'clear-scope-ref');
      setRouteScopeError(scopeError);
      return;
    }
    let pinnedProvider: string | null = null;
    let pinnedModel: string | null = null;
    if (source === 'set') {
      if (routeScopeSetPinnedProviderInput.length > 0) {
        if (
          !isLiveRouteScopeToken(
            routeScopeSetPinnedProviderInput,
            LIVE_ROUTE_SCOPE_PIN_PROVIDER_CHARS,
          )
        ) {
          setPendingPinApproval(null);
          setRouteScopeStatus(null);
          setRouteScopeInvalidField('set-pinned-provider');
          setRouteScopeError(
            `Pinned provider must be 1-${LIVE_ROUTE_SCOPE_PIN_PROVIDER_CHARS} characters of letters, digits, underscores, hyphens, dots or colons.`,
          );
          return;
        }
        pinnedProvider = routeScopeSetPinnedProviderInput;
      }
      if (routeScopeSetPinnedModelInput.length > 0) {
        if (
          !isLiveRouteScopeToken(routeScopeSetPinnedModelInput, LIVE_ROUTE_SCOPE_PIN_MODEL_CHARS)
        ) {
          setPendingPinApproval(null);
          setRouteScopeStatus(null);
          setRouteScopeInvalidField('set-pinned-model');
          setRouteScopeError(
            `Pinned model must be 1-${LIVE_ROUTE_SCOPE_PIN_MODEL_CHARS} characters of letters, digits, underscores, hyphens, dots or colons.`,
          );
          return;
        }
        pinnedModel = routeScopeSetPinnedModelInput;
      }
    }
    setRouteScopeError(null);
    setRouteScopeInvalidField(null);
    setRouteScopeStatus(null);
    setPendingRouteScopeSet(null);
    setPendingRouteScopeClear(null);
    setPendingPinApproval({
      action: source === 'set' ? 'set' : 'clear',
      scope,
      scopeRef,
      pinnedProvider,
      pinnedModel,
    });
  };

  const closeRouteScopeGate = () => {
    if (routeScopeBusyRef.current) {
      return;
    }
    setPendingRouteScopeSet(null);
    setPendingRouteScopeClear(null);
    setPendingPinApproval(null);
    setRouteScopeError(null);
    setRouteScopeInvalidField(null);
  };

  const confirmRouteScopeSet = async () => {
    if (
      csrfToken === null ||
      connectedProject === null ||
      pendingRouteScopeSet === null ||
      routeScopeBusyRef.current
    ) {
      return;
    }
    const project = connectedProject;
    const epoch = sessionEpochRef.current;
    const pending = pendingRouteScopeSet;
    routeScopeBusyRef.current = true;
    setRouteScopeBusy(true);
    setRouteScopeError(null);
    setRouteScopeInvalidField(null);
    setRouteScopeStatus(null);
    const result = await setLiveRouteScope({
      apiBase: base,
      projectId: project,
      scope: pending.scope,
      scopeRef: pending.scopeRef,
      routeMode: pending.routeMode,
      policy: pending.policy,
      localOnly: pending.localOnly,
      allowedProviders: pending.allowedProviders,
      pinnedProvider: pending.pinnedProvider,
      pinnedModel: pending.pinnedModel,
      paidFallbackAuthorized: pending.paidFallbackAuthorized,
      approvalId: pending.approvalId,
      csrfToken,
      fetchImpl: sessionFetch,
    });
    if (sessionEpochRef.current !== epoch) {
      return;
    }
    routeScopeBusyRef.current = false;
    setRouteScopeBusy(false);
    setPendingRouteScopeSet(null);
    if (!result.ok) {
      setRouteScopeError(writeErrorText(result.label));
      return;
    }
    const updated = result.value;
    setRouteScopePendingApprovalId(null);
    setRouteScopeList((current) =>
      current === null || current.project_id !== project
        ? current
        : mergeLiveRouteScopeSetting(current, updated),
    );
    setRouteScopeStatus(`Route scope set for ${updated.scope}:${updated.scope_ref}.`);
  };

  const confirmRouteScopeClear = async () => {
    if (
      csrfToken === null ||
      connectedProject === null ||
      pendingRouteScopeClear === null ||
      routeScopeBusyRef.current
    ) {
      return;
    }
    const project = connectedProject;
    const epoch = sessionEpochRef.current;
    const pending = pendingRouteScopeClear;
    routeScopeBusyRef.current = true;
    setRouteScopeBusy(true);
    setRouteScopeError(null);
    setRouteScopeInvalidField(null);
    setRouteScopeStatus(null);
    const result = await clearLiveRouteScope({
      apiBase: base,
      projectId: project,
      scope: pending.scope,
      scopeRef: pending.scopeRef,
      approvalId: pending.approvalId,
      csrfToken,
      fetchImpl: sessionFetch,
    });
    if (sessionEpochRef.current !== epoch) {
      return;
    }
    routeScopeBusyRef.current = false;
    setRouteScopeBusy(false);
    setPendingRouteScopeClear(null);
    if (!result.ok) {
      setRouteScopeError(writeErrorText(result.label));
      return;
    }
    const removed = result.value;
    setRouteScopePendingApprovalId(null);
    if (removed !== null) {
      setRouteScopeList((current) =>
        current === null || current.project_id !== project
          ? current
          : {
              ...current,
              settings: current.settings.filter(
                (entry) =>
                  !(entry.scope === removed.scope && entry.scope_ref === removed.scope_ref),
              ),
            },
      );
      setRouteScopeStatus(`Route scope cleared for ${removed.scope}:${removed.scope_ref}.`);
    } else {
      setRouteScopeStatus(`No route scope row existed for ${pending.scope}:${pending.scopeRef}.`);
    }
  };

  const confirmPinApproval = async () => {
    if (
      csrfToken === null ||
      connectedProject === null ||
      pendingPinApproval === null ||
      routeScopeBusyRef.current
    ) {
      return;
    }
    const project = connectedProject;
    const epoch = sessionEpochRef.current;
    const pending = pendingPinApproval;
    routeScopeBusyRef.current = true;
    setRouteScopeBusy(true);
    setRouteScopeError(null);
    setRouteScopeInvalidField(null);
    setRouteScopeStatus(null);
    const result = await requestLivePinApproval(
      pending.action === 'set'
        ? {
            apiBase: base,
            projectId: project,
            action: 'set',
            scope: pending.scope,
            scopeRef: pending.scopeRef,
            pinnedProvider: pending.pinnedProvider,
            pinnedModel: pending.pinnedModel,
            csrfToken,
            fetchImpl: sessionFetch,
          }
        : {
            apiBase: base,
            projectId: project,
            action: 'clear',
            scope: pending.scope,
            scopeRef: pending.scopeRef,
            csrfToken,
            fetchImpl: sessionFetch,
          },
    );
    // Only the request of the current connection epoch clears the busy state:
    // disconnect/reconnect already reset it (resetWriteState), so a stale
    // completion can never clear a newer in-flight pin-approval request.
    if (sessionEpochRef.current !== epoch) {
      return;
    }
    routeScopeBusyRef.current = false;
    setRouteScopeBusy(false);
    setPendingPinApproval(null);
    if (!result.ok) {
      setRouteScopeError(writeErrorText(result.label));
      return;
    }
    const approvalId = result.value.approval_id;
    setRouteScopePendingApprovalId(approvalId);
    setRouteScopeStatus(
      `Pending pin approval ${approvalId}. Decide it in the Approval inbox section, then use the approval id in the set or clear form.`,
    );
  };

  const emergencyTaskKey = (task: { project_id: string; task_id: string }): string =>
    `${task.project_id}\u0000${task.task_id}`;
  const emergencyTaskLabel = (task: { project_id: string; task_id: string }): string =>
    `${task.project_id}/${task.task_id}`;
  const selectedEmergencyTasks = useMemo<LiveEmergencySelection[]>(() => {
    const tasks = emergencyReport?.report.halted_tasks ?? [];
    return tasks
      .filter((task) => !task.released && emergencySelectedKeys.includes(emergencyTaskKey(task)))
      .map((task) => ({ project_id: task.project_id, task_id: task.task_id }));
  }, [emergencyReport, emergencySelectedKeys]);

  const loadEmergencyStop = async () => {
    if (
      csrfToken === null ||
      connectedProject === null ||
      emergencyLoadBusyRef.current ||
      emergencyBusyRef.current
    ) {
      return;
    }
    const project = connectedProject;
    const epoch = sessionEpochRef.current;
    emergencyLoadBusyRef.current = true;
    setEmergencyLoadBusy(true);
    setPendingEmergencyActivate(false);
    setPendingEmergencyRelease(null);
    setEmergencyError(null);
    setEmergencyStatus(null);
    const result = await fetchLiveEmergencyStopReport({ apiBase: base, fetchImpl: sessionFetch });
    // Only the request of the current connection epoch clears the busy state:
    // disconnect/reconnect already reset it (resetWriteState), so a stale
    // completion can never clear a newer in-flight load.
    if (sessionEpochRef.current !== epoch) {
      return;
    }
    emergencyLoadBusyRef.current = false;
    setEmergencyLoadBusy(false);
    if (!result.ok) {
      setEmergencyState(null);
      setEmergencyReport(null);
      setEmergencySelectedKeys([]);
      setEmergencyError(writeErrorText(result.label));
      return;
    }
    setEmergencyUnconfirmed(false);
    setEmergencyState(result.value.emergency_stop);
    setEmergencyReport(result.value);
    setEmergencySelectedKeys([]);
    setEmergencyStatus(`Emergency stop loaded for the connected session (${project}).`);
  };

  const reviewEmergencyActivate = () => {
    if (connectedProject === null || emergencyBusyRef.current) {
      return;
    }
    emergencyFocusReturnRef.current = emergencyTriggerRef.current;
    setPendingEmergencyRelease(null);
    setEmergencyError(null);
    setEmergencyStatus(null);
    setPendingEmergencyActivate(true);
  };

  const reviewEmergencyRelease = () => {
    if (connectedProject === null || emergencyState === null || emergencyBusyRef.current) {
      return;
    }
    emergencyFocusReturnRef.current = emergencyReleaseTriggerRef.current;
    setPendingEmergencyActivate(false);
    setEmergencyError(null);
    setEmergencyStatus(null);
    setPendingEmergencyRelease({
      expectedVersion: emergencyState.version,
      selected: selectedEmergencyTasks,
    });
  };

  const closeEmergencyConfirm = () => {
    if (emergencyBusyRef.current) {
      return;
    }
    setPendingEmergencyActivate(false);
    setPendingEmergencyRelease(null);
    setEmergencyError(null);
  };

  const confirmEmergencyActivate = async () => {
    if (
      csrfToken === null ||
      connectedProject === null ||
      !pendingEmergencyActivate ||
      emergencyBusyRef.current
    ) {
      return;
    }
    const epoch = sessionEpochRef.current;
    emergencyBusyRef.current = true;
    setEmergencyBusy(true);
    setEmergencyError(null);
    setEmergencyStatus(null);
    const result = await activateLiveEmergencyStop({
      apiBase: base,
      csrfToken,
      fetchImpl: sessionFetch,
    });
    // Only the request of the current connection epoch clears the busy state:
    // disconnect/reconnect already reset it (resetWriteState), so a stale
    // completion can never clear a newer in-flight emergency-stop request.
    if (sessionEpochRef.current !== epoch) {
      return;
    }
    emergencyBusyRef.current = false;
    setEmergencyBusy(false);
    setPendingEmergencyActivate(false);
    if (!result.ok) {
      setEmergencyUnconfirmed(true);
      setEmergencyError(writeErrorText(result.label));
      return;
    }
    setEmergencyUnconfirmed(false);
    setEmergencyState(result.value.emergency_stop);
    setEmergencyReport(null);
    setEmergencySelectedKeys([]);
    setEmergencyStatus(
      `Emergency stop activated (version ${result.value.emergency_stop.version}). Load emergency stop to refresh the report.`,
    );
  };

  const confirmEmergencyRelease = async () => {
    if (
      csrfToken === null ||
      connectedProject === null ||
      pendingEmergencyRelease === null ||
      emergencyBusyRef.current
    ) {
      return;
    }
    const epoch = sessionEpochRef.current;
    const { expectedVersion, selected } = pendingEmergencyRelease;
    emergencyBusyRef.current = true;
    setEmergencyBusy(true);
    setEmergencyError(null);
    setEmergencyStatus(null);
    const result = await releaseLiveEmergencyStop({
      apiBase: base,
      expectedVersion,
      selected,
      csrfToken,
      fetchImpl: sessionFetch,
    });
    if (sessionEpochRef.current !== epoch) {
      return;
    }
    emergencyBusyRef.current = false;
    setEmergencyBusy(false);
    setPendingEmergencyRelease(null);
    if (!result.ok) {
      setEmergencyUnconfirmed(true);
      setEmergencyError(writeErrorText(result.label));
      return;
    }
    setEmergencyUnconfirmed(false);
    setEmergencyState(result.value.emergency_stop);
    setEmergencyReport(null);
    setEmergencySelectedKeys([]);
    setEmergencyStatus(
      `Emergency stop released (version ${result.value.emergency_stop.version}). Load emergency stop to refresh the report.`,
    );
  };

  const toggleEmergencyTask = (key: string) => {
    setEmergencySelectedKeys((current) => {
      if (current.includes(key)) {
        return current.filter((item) => item !== key);
      }
      if (current.length >= LIVE_EMERGENCY_MAX_SELECTED) {
        return current;
      }
      return [...current, key];
    });
  };

  useEffect(() => {
    if (pendingEmergencyActivate || pendingEmergencyRelease !== null) {
      emergencyConfirmRef.current?.focus();
      return;
    }
    const previous = emergencyFocusReturnRef.current;
    emergencyFocusReturnRef.current = null;
    if (previous === null) {
      return;
    }
    // A successful release removes the `Release emergency stop` trigger in the same
    // update (the state becomes inactive), so the stored trigger can already
    // be detached: fall back to the stable `Load emergency stop` control.
    if (previous.isConnected) {
      previous.focus();
      return;
    }
    emergencyFallbackRef.current?.focus();
  }, [pendingEmergencyActivate, pendingEmergencyRelease]);

  if (!baseResult.ok) {
    return (
      <main className="sb-live" data-testid="live-workspace" data-live-source="live">
        <div className="sb-live-card" role="alert" data-testid="live-error">
          <h1>Live connection unavailable</h1>
          <p>{baseResult.label}</p>
        </div>
      </main>
    );
  }

  const selectTask = (taskId: string) => {
    setSelectedTaskId(taskId);
    if (connectedProject !== null) {
      const stored = readLiveDraft(storage, connectedProject, taskId);
      setDraft(stored.ok ? stored.value : '');
      setDraftLabel(stored.ok ? null : stored.label);
    }
  };

  const title = (
    <div className="sb-live-title">
      <span className="sb-live-brand" aria-hidden="true">
        <span className="ph ph-plugs-connected" aria-hidden="true" />
      </span>
      <h1>ImpKeeper Workbench</h1>
      <span className="sb-live-tag" data-testid="live-tag">
        <span className="ph ph-broadcast" aria-hidden="true" />
        {LIVE_SOURCE_LABEL}
      </span>
    </div>
  );
  const note = (
    <p className="sb-live-note" data-testid="live-note">
      Live view: the task list and stored task events arrive from the product API. An owner can
      submit a task id and required goal, stop, cancel or resume the selected task, send a steering
      note with optional invalidated steps and approvals, load the pending approval inbox with
      confirmation-gated decisions, load or change stored route-scope settings with
      confirmation-gated set, clear and pin-approval requests and load, activate or release the
      instance-global emergency stop with confirmation here. The view also loads the project's live
      extension metadata read-only on an explicit request without confirmation; approval creation
      stays outside this view.
    </p>
  );

  return (
    <main
      className={csrfToken === null ? 'sb-live' : 'sb-live sb-live--app'}
      data-testid="live-workspace"
      data-live-source="live"
      data-live-phase={activeStream.phase}
      {...{
        [THEME_ATTRIBUTES.family]: theme.family,
        [THEME_ATTRIBUTES.appearance]: theme.appearance,
        [THEME_ATTRIBUTES.layout]: 'workbench',
        [THEME_ATTRIBUTES.motion]: 'expressive',
        [THEME_ATTRIBUTES.reduceMotion]: reducedMotion ? 'true' : 'false',
      }}
      style={rootStyle}
    >
      {csrfToken === null ? (
        <>
          <header className="sb-live-header">
            {title}
            {note}
          </header>
          <section className="sb-live-card" aria-label="Connect to the product API">
            <h2>Connect</h2>
            {sessionEnded !== null ? (
              <div
                className="sb-live-banner"
                role="alert"
                tabIndex={-1}
                ref={sessionEndedRef}
                data-testid="live-session-ended"
              >
                <span className="ph ph-warning-circle" aria-hidden="true" />
                <span>
                  {sessionEnded.label}. This device is no longer connected and nothing is sent
                  again.{' '}
                  {sessionEnded.writeUnknown
                    ? 'The outcome of a write sent before the session ended is unknown: after reconnecting, check whether it took effect before sending it again. '
                    : ''}
                  Enter a new one-time enrollment token to reconnect; drafts stored on this device
                  are kept.
                </span>
              </div>
            ) : null}
            <form
              className="sb-live-form"
              data-testid="live-connect-form"
              onSubmit={(event) => {
                event.preventDefault();
                if (busyRef.current) {
                  return;
                }
                busyRef.current = true;
                void connect().finally(() => {
                  busyRef.current = false;
                });
              }}
            >
              <label className="sb-live-field">
                <span>Project</span>
                <input
                  type="text"
                  name="project"
                  data-testid="live-project-input"
                  value={projectInput}
                  autoComplete="off"
                  spellCheck={false}
                  onChange={(event) => setProjectInput(event.target.value)}
                />
              </label>
              <label className="sb-live-field">
                <span>One-time enrollment token</span>
                <input
                  type="password"
                  name="enrollment-token"
                  data-testid="live-token-input"
                  value={tokenInput}
                  autoComplete="off"
                  spellCheck={false}
                  onChange={(event) => setTokenInput(event.target.value)}
                />
              </label>
              <label className="sb-live-field">
                <span>Device name (optional)</span>
                <input
                  type="text"
                  name="device-name"
                  data-testid="live-device-input"
                  value={deviceName}
                  autoComplete="off"
                  spellCheck={false}
                  onChange={(event) => setDeviceName(event.target.value)}
                />
              </label>
              <div className="sb-live-actions">
                <button
                  type="submit"
                  className="sb-live-primary"
                  data-testid="live-connect"
                  disabled={busy}
                >
                  Connect
                </button>
              </div>
            </form>
            <p className="sb-live-hint">
              The enrollment token is sent once in the request header and is never stored; the
              browser stays paired through reloads and service restarts until it is unpaired or
              unused for 30 days.
            </p>
            {error !== null ? (
              <div className="sb-live-banner" role="alert" data-testid="live-error">
                <span className="ph ph-warning-circle" aria-hidden="true" />
                <span>{error}</span>
              </div>
            ) : null}
          </section>
        </>
      ) : (
        <LiveWorkbench
          storage={storage}
          title={title}
          approvalStatus={
            approvalList === null
              ? 'Approvals: not loaded'
              : `Approvals: ${approvalList.approvals.length}${approvalList.truncated ? '+' : ''} pending (last read)`
          }
          approvalsPending={(approvalList?.approvals.length ?? 0) > 0}
          emergencyStatus={
            emergencyUnconfirmed
              ? 'Emergency stop: unconfirmed'
              : emergencyState === null
                ? 'Emergency stop: not loaded'
                : `Emergency stop: ${emergencyState.active ? 'active' : 'inactive'} (last read)`
          }
          inspectorMessages={[
            controlError,
            controlStatus,
            steerError,
            steerStatus,
            approvalError,
            approvalStatus,
            routeScopeError,
            routeScopeStatus,
            extensionsError,
            emergencyError,
            emergencyStatus,
          ]}
          emergencyActive={emergencyState?.active === true}
          banner={
            error !== null ? (
              <div className="sb-live-banner" role="alert" data-testid="live-error">
                <span className="ph ph-warning-circle" aria-hidden="true" />
                <span>{error}</span>
              </div>
            ) : null
          }
          left={
            <>
              <section className="sb-live-card" aria-label="Connection">
                <div className="sb-live-connbar">
                  <span className="sb-live-conn-item">
                    <span className="ph ph-folder" aria-hidden="true" /> Project{' '}
                    <code data-testid="live-project">{connectedProject}</code>
                  </span>
                  <span
                    className="sb-live-conn-state"
                    data-testid="live-phase"
                    data-phase={activeStream.phase}
                  >
                    <span className={`ph ${PHASE_ICONS[activeStream.phase]}`} aria-hidden="true" />
                    {phaseLabel(activeStream)}
                  </span>
                  <div className="sb-live-actions">
                    <button
                      type="button"
                      className="sb-live-button"
                      data-testid="live-reload-tasks"
                      disabled={busy || connectedProject === null}
                      onClick={() => {
                        if (connectedProject !== null) {
                          void loadTasks(connectedProject);
                        }
                      }}
                    >
                      Reload tasks
                    </button>
                    <button
                      type="button"
                      className="sb-live-button"
                      data-testid="live-disconnect"
                      onClick={disconnect}
                    >
                      Disconnect
                    </button>
                    <button
                      type="button"
                      className="sb-live-button"
                      data-testid="live-unpair"
                      onClick={() => setPendingUnpair(true)}
                    >
                      Unpair device
                    </button>
                  </div>
                </div>
                {pendingUnpair ? (
                  <div className="sb-live-confirm" role="group" aria-label="Confirm unpairing">
                    <p>Unpair this browser? It needs a new enrollment token to connect again.</p>
                    <div className="sb-live-actions">
                      <button
                        type="button"
                        className="sb-live-primary"
                        data-testid="live-unpair-confirm"
                        onClick={() => {
                          void unpair();
                        }}
                      >
                        Confirm unpair
                      </button>
                      <button
                        type="button"
                        className="sb-live-button"
                        data-testid="live-unpair-close"
                        onClick={() => setPendingUnpair(false)}
                      >
                        Close confirmation
                      </button>
                    </div>
                  </div>
                ) : null}
              </section>

              <LiveTaskListSection
                taskList={taskList}
                selectedTaskId={selectedTaskId}
                onSelect={selectTask}
              />
              <details className="sb-live-about">
                <summary>About this view</summary>
                {note}
              </details>
            </>
          }
          centre={
            <>
              <section className="sb-live-card" aria-label="Live task stream">
                {selectedTask === null ? (
                  <p className="sb-live-empty" data-testid="live-stream-empty">
                    Select a task to follow its recorded events.
                  </p>
                ) : (
                  <>
                    <div className="sb-live-stream-head">
                      <h2>
                        Stream <code>{selectedTask.task_id}</code>
                      </h2>
                      <span
                        className="sb-live-conn-state"
                        data-testid="live-stream-phase"
                        data-phase={activeStream.phase}
                      >
                        <span
                          className={`ph ${PHASE_ICONS[activeStream.phase]}`}
                          aria-hidden="true"
                        />
                        {phaseLabel(activeStream)}
                      </span>
                    </div>
                    <p className="sb-live-hint" data-testid="live-stream-count">
                      {events.length} recorded events · last sequence {activeStream.lastSeq}
                      {cursorStored ? ' · cursor retained on this device' : ''}
                    </p>
                    <p
                      className="sb-live-hint"
                      data-testid="live-cursor-state"
                      data-cursor-state={cursorState}
                    >
                      {cursorState === 'restored'
                        ? 'Resumed from the stored cursor for this task.'
                        : cursorState === 'cleared'
                          ? 'Stored cursor cleared; the next stream will start fresh.'
                          : 'Fresh stream start; no stored cursor was restored.'}
                    </p>
                    {cursorLabel !== null ? (
                      <div className="sb-live-banner" role="alert" data-testid="live-cursor-error">
                        <span className="ph ph-warning-circle" aria-hidden="true" />
                        <span>Cursor storage rejected: {cursorLabel}</span>
                      </div>
                    ) : null}
                    <p
                      className="sb-live-status"
                      role="status"
                      data-testid="live-stream-announcement"
                    >
                      {events.length === 0 ? 'No recorded events yet.' : groupAnnouncement(groups)}
                    </p>
                    {activeStream.phase === 'resync' ? (
                      <div className="sb-live-banner" role="alert" data-testid="live-resync">
                        <span className="ph ph-warning-circle" aria-hidden="true" />
                        <span>
                          Resync required: events before sequence {activeStream.resyncMinSeq ?? '?'}{' '}
                          were pruned and are not shown. The stream never skips events silently.
                        </span>
                      </div>
                    ) : null}
                    {activeStream.phase === 'failed' ? (
                      <div className="sb-live-banner" role="alert" data-testid="live-stream-failed">
                        <span className="ph ph-x-circle" aria-hidden="true" />
                        <span>
                          Stream failed: {failureText(activeStream.failure)}
                          {activeStream.failure === 'invalid_cursor' ||
                          activeStream.failure === 'cursor_binding_mismatch'
                            ? cursorState === 'cleared'
                              ? ' It was cleared. Choose Restart stream to load the events from the start.'
                              : ' It could not be cleared, so Restart stream will be refused again. Allow this site to change its stored data and retry.'
                            : null}
                        </span>
                      </div>
                    ) : null}
                    <div className="sb-live-actions">
                      <button
                        type="button"
                        className="sb-live-button"
                        data-testid="live-restart-stream"
                        onClick={restartStream}
                      >
                        Restart stream
                      </button>
                    </div>
                    {events.length === 0 ? (
                      <p className="sb-live-empty" data-testid="live-events-empty">
                        No recorded events yet.
                      </p>
                    ) : (
                      <LiveEventList
                        key={selectedTask.task_id}
                        entries={entries}
                        loadResult={(seq) =>
                          fetchLiveToolResult({
                            apiBase: base,
                            projectId: connectedProject ?? '',
                            taskId: selectedTask.task_id,
                            seq,
                            fetchImpl: sessionFetch,
                          })
                        }
                      />
                    )}
                    <div className="sb-live-draft">
                      <label className="sb-live-field" htmlFor="live-draft-input">
                        <span>Composer draft (not sent)</span>
                      </label>
                      <textarea
                        id="live-draft-input"
                        data-testid="live-draft"
                        value={draft}
                        rows={4}
                        maxLength={4000}
                        onChange={(event) => changeDraft(event.target.value)}
                      />
                      <p className="sb-live-hint" data-testid="live-draft-note">
                        Drafts stay on this device per project and task and are never sent
                        automatically. Use the goal field in the owner task submission section to
                        send a goal; this per-task draft is not transmitted.
                      </p>
                      {draftLabel !== null ? (
                        <div className="sb-live-banner" role="alert" data-testid="live-draft-error">
                          <span className="ph ph-warning-circle" aria-hidden="true" />
                          <span>Draft storage rejected: {draftLabel}</span>
                        </div>
                      ) : null}
                    </div>
                  </>
                )}
              </section>
              <section className="sb-live-card" aria-label="Owner task submission">
                <h2>Submit a task (owner)</h2>
                <p className="sb-live-hint" data-testid="live-write-note">
                  Writing uses this paired owner device and an explicit confirmation. The task id
                  and a bounded goal (1-{LIVE_GOAL_MAX_CHARS} characters, non-blank on one line,
                  without control characters or line/paragraph separators) are sent after
                  confirmation; the per-task free-text draft stays on this device.
                </p>
                <form
                  className="sb-live-form"
                  data-testid="live-submit-form"
                  onSubmit={(event) => {
                    event.preventDefault();
                    reviewSubmit();
                  }}
                >
                  <label className="sb-live-field">
                    <span>Task id</span>
                    <input
                      type="text"
                      name="task-id"
                      data-testid="live-task-id-input"
                      value={taskIdInput}
                      autoComplete="off"
                      spellCheck={false}
                      onChange={(event) => setTaskIdInput(event.target.value)}
                    />
                  </label>
                  <label className="sb-live-field">
                    <span>Goal</span>
                    <input
                      type="text"
                      name="goal"
                      data-testid="live-goal-input"
                      value={goalInput}
                      autoComplete="off"
                      spellCheck={false}
                      aria-describedby="live-goal-note"
                      onChange={(event) => changeGoal(event.target.value)}
                    />
                  </label>
                  <p className="sb-live-hint" id="live-goal-note" data-testid="live-goal-note">
                    Required free-text goal: 1-{LIVE_GOAL_MAX_CHARS} characters with non-whitespace
                    text, without control characters or U+2028/U+2029 line/paragraph separators.
                    Stored as a draft on this device per project and sent only after confirmation.
                  </p>
                  {goalDraftLabel !== null ? (
                    <div
                      className="sb-live-banner"
                      role="alert"
                      data-testid="live-goal-draft-error"
                    >
                      <span className="ph ph-warning-circle" aria-hidden="true" />
                      <span>Goal draft storage rejected: {goalDraftLabel}</span>
                    </div>
                  ) : null}
                  <div className="sb-live-actions">
                    <button
                      type="submit"
                      className="sb-live-primary"
                      data-testid="live-submit-review"
                      disabled={writeBusy}
                    >
                      Review submission
                    </button>
                  </div>
                </form>
                {pendingSubmit !== null ? (
                  <div
                    className="sb-live-confirm"
                    role="group"
                    aria-label="Confirm task submission"
                    data-testid="live-submit-confirm-panel"
                  >
                    <p data-testid="live-submit-confirm-text">
                      Submit task <code>{pendingSubmit.taskId}</code> to project{' '}
                      <code>{connectedProject}</code>? This creates a queued task in the product API
                      with the goal <code>{pendingSubmit.goal}</code>.
                    </p>
                    <div className="sb-live-actions">
                      <button
                        type="button"
                        className="sb-live-primary"
                        data-testid="live-submit-confirm"
                        disabled={writeBusy}
                        onClick={() => {
                          void confirmSubmit();
                        }}
                      >
                        Confirm submit task
                      </button>
                      <button
                        type="button"
                        className="sb-live-button"
                        data-testid="live-submit-close"
                        disabled={writeBusy}
                        onClick={() => {
                          setPendingSubmit(null);
                          setWriteError(null);
                        }}
                      >
                        Close confirmation
                      </button>
                    </div>
                  </div>
                ) : null}
                {writeError !== null ? (
                  <div className="sb-live-banner" role="alert" data-testid="live-write-error">
                    <span className="ph ph-warning-circle" aria-hidden="true" />
                    <span>{writeError}</span>
                  </div>
                ) : null}
                {writeStatus !== null ? (
                  <p className="sb-live-status" role="status" data-testid="live-write-status">
                    {writeStatus}
                  </p>
                ) : null}
              </section>
            </>
          }
          right={
            <>
              {selectedTask !== null ? (
                <section
                  className="sb-live-card"
                  aria-label="Task controls"
                  data-testid="live-task-controls"
                >
                  <h2 ref={controlHeadingRef} tabIndex={-1}>
                    Task controls
                  </h2>
                  <p className="sb-live-hint" data-testid="live-controls-note">
                    Pause, stop, cancel or resume the selected task{' '}
                    <code>{selectedTask.task_id}</code> through the product API control route. Pause
                    is offered only while the task status allows it. Each action needs an explicit
                    confirmation; approval creation and configuration stay outside this view.
                  </p>
                  <div className="sb-live-actions">
                    {LIVE_CONTROL_ACTIONS.filter(
                      (action) =>
                        action !== 'pause' || LIVE_PAUSABLE_STATUSES.includes(selectedTask.status),
                    ).map((action) => (
                      <button
                        key={action}
                        type="button"
                        className="sb-live-button"
                        data-testid={`live-control-${action}`}
                        disabled={controlBusy}
                        onClick={(event) => {
                          controlTriggerRef.current = event.currentTarget;
                          reviewControl(action);
                        }}
                      >
                        {CONTROL_BUTTON_LABELS[action]}
                      </button>
                    ))}
                  </div>
                  {pendingControl !== null ? (
                    <div
                      className="sb-live-confirm"
                      role="group"
                      aria-label="Confirm task control"
                      data-testid="live-control-confirm-panel"
                    >
                      <p data-testid="live-control-confirm-text">
                        {CONTROL_ACTION_VERBS[pendingControl.action]} task{' '}
                        <code>{selectedTaskId}</code> in project <code>{connectedProject}</code> at
                        expected version <code>{pendingControl.expectedVersion}</code>? This sends
                        one control request to the product API.
                        {pendingControl.action === 'pause'
                          ? ' The task keeps its last saved checkpoint; later unsaved work is not captured. A provider call already in flight is cancelled and its partial answer discarded; the provider may still charge for it, and the call is repeated after resume, at extra cost.'
                          : ''}
                      </p>
                      <div className="sb-live-actions">
                        <button
                          type="button"
                          className="sb-live-primary"
                          data-testid="live-control-confirm"
                          ref={controlConfirmRef}
                          aria-disabled={controlBusy}
                          onClick={() => {
                            void confirmControl();
                          }}
                        >
                          Confirm {pendingControl.action} task
                        </button>
                        <button
                          type="button"
                          className="sb-live-button"
                          data-testid="live-control-close"
                          aria-disabled={controlBusy}
                          onClick={closeControlConfirm}
                        >
                          Close confirmation
                        </button>
                      </div>
                    </div>
                  ) : null}
                  {controlError !== null ? (
                    <div className="sb-live-banner" role="alert" data-testid="live-control-error">
                      <span className="ph ph-warning-circle" aria-hidden="true" />
                      <span>{controlError}</span>
                    </div>
                  ) : null}
                  {controlStatus !== null ? (
                    <p className="sb-live-status" role="status" data-testid="live-control-status">
                      {controlStatus}
                    </p>
                  ) : null}
                </section>
              ) : null}

              {selectedTask !== null ? (
                <section className="sb-live-card" aria-label="Steering" data-testid="live-steering">
                  <h2>Steering</h2>
                  <p className="sb-live-hint" data-testid="live-steering-note">
                    Send a steering request for the selected task{' '}
                    <code>{selectedTask.task_id}</code> through the product API steering route. At
                    least one of an optional note, invalidated steps or invalidated approvals is
                    required; approval creation and configuration stay outside this view.
                  </p>
                  <form
                    className="sb-live-form"
                    data-testid="live-steer-form"
                    onSubmit={(event) => {
                      event.preventDefault();
                      steerTriggerRef.current = steerReviewRef.current;
                      reviewSteer();
                    }}
                  >
                    <label className="sb-live-field">
                      <span>Steering note (optional)</span>
                      <input
                        type="text"
                        name="steer-note"
                        data-testid="live-steer-note-input"
                        value={steerNote}
                        autoComplete="off"
                        spellCheck={false}
                        aria-describedby={
                          steerNoteInvalid
                            ? 'live-steer-note-hint live-steer-note-error'
                            : 'live-steer-note-hint'
                        }
                        aria-invalid={steerNoteInvalid ? true : undefined}
                        onChange={(event) => setSteerNote(event.target.value)}
                      />
                    </label>
                    <p
                      className="sb-live-hint"
                      id="live-steer-note-hint"
                      data-testid="live-steer-note-hint"
                    >
                      Optional steering note: when present 1-{LIVE_NOTE_MAX_CHARS} characters
                      without control characters. The note is sent only after confirmation with the
                      expected version, from step and any invalidated steps or approvals of the
                      selected task.
                    </p>
                    <label className="sb-live-field">
                      <span>Invalidated steps (optional)</span>
                      <input
                        type="text"
                        name="steer-invalidated-steps"
                        data-testid="live-steer-steps-input"
                        value={steerStepsInput}
                        autoComplete="off"
                        spellCheck={false}
                        aria-describedby={
                          steerStepsInvalid
                            ? 'live-steer-steps-hint live-steer-steps-error'
                            : 'live-steer-steps-hint'
                        }
                        aria-invalid={steerStepsInvalid ? true : undefined}
                        onChange={(event) => setSteerStepsInput(event.target.value)}
                      />
                    </label>
                    <p
                      className="sb-live-hint"
                      id="live-steer-steps-hint"
                      data-testid="live-steer-steps-hint"
                    >
                      Optional comma-separated whole step numbers, each at least the from step
                      (currently {selectedTask.step}); at most {LIVE_STEER_MAX_ITEMS} unique steps
                      up to {LIVE_STEP_MAX}.
                    </p>
                    <label className="sb-live-field">
                      <span>Invalidated approvals (optional)</span>
                      <input
                        type="text"
                        name="steer-invalidated-approvals"
                        data-testid="live-steer-approvals-input"
                        value={steerApprovalsInput}
                        autoComplete="off"
                        spellCheck={false}
                        aria-describedby={
                          steerApprovalsInvalid
                            ? 'live-steer-approvals-hint live-steer-approvals-error'
                            : 'live-steer-approvals-hint'
                        }
                        aria-invalid={steerApprovalsInvalid ? true : undefined}
                        onChange={(event) => setSteerApprovalsInput(event.target.value)}
                      />
                    </label>
                    <p
                      className="sb-live-hint"
                      id="live-steer-approvals-hint"
                      data-testid="live-steer-approvals-hint"
                    >
                      Optional comma-separated approval ids of 1-64 characters (letters, digits, _,
                      -, ., :); at most {LIVE_STEER_MAX_ITEMS}.
                    </p>
                    <div className="sb-live-actions">
                      <button
                        type="submit"
                        className="sb-live-primary"
                        data-testid="live-steer-review"
                        ref={steerReviewRef}
                        disabled={steerBusy}
                      >
                        Review steering
                      </button>
                    </div>
                  </form>
                  {pendingSteer !== null ? (
                    <div
                      className="sb-live-confirm"
                      role="group"
                      aria-label="Confirm steering"
                      data-testid="live-steer-confirm-panel"
                    >
                      <p data-testid="live-steer-confirm-text">
                        Steer task <code>{selectedTaskId}</code> in project{' '}
                        <code>{connectedProject}</code> from step{' '}
                        <code>{pendingSteer.fromStep}</code> at expected version{' '}
                        <code>{pendingSteer.expectedVersion}</code> with the note{' '}
                        <code>{pendingSteer.note ?? 'none'}</code>, invalidated steps{' '}
                        <code>
                          {pendingSteer.invalidatedSteps.length === 0
                            ? 'none'
                            : pendingSteer.invalidatedSteps.join(', ')}
                        </code>{' '}
                        and invalidated approvals{' '}
                        <code>
                          {pendingSteer.invalidatedApprovals.length === 0
                            ? 'none'
                            : pendingSteer.invalidatedApprovals.join(', ')}
                        </code>
                        ? This sends one steering request to the product API.
                      </p>
                      <div className="sb-live-actions">
                        <button
                          type="button"
                          className="sb-live-primary"
                          data-testid="live-steer-confirm"
                          ref={steerConfirmRef}
                          aria-disabled={steerBusy}
                          onClick={() => {
                            void confirmSteer();
                          }}
                        >
                          Confirm steering
                        </button>
                        <button
                          type="button"
                          className="sb-live-button"
                          data-testid="live-steer-close"
                          aria-disabled={steerBusy}
                          onClick={closeSteerConfirm}
                        >
                          Close confirmation
                        </button>
                      </div>
                    </div>
                  ) : null}
                  {steerError !== null ? (
                    <div
                      className="sb-live-banner"
                      role="alert"
                      data-testid="live-steer-error"
                      id={
                        steerNoteInvalid
                          ? 'live-steer-note-error'
                          : steerStepsInvalid
                            ? 'live-steer-steps-error'
                            : steerApprovalsInvalid
                              ? 'live-steer-approvals-error'
                              : undefined
                      }
                    >
                      <span className="ph ph-warning-circle" aria-hidden="true" />
                      <span>{steerError}</span>
                    </div>
                  ) : null}
                  {steerStatus !== null ? (
                    <p className="sb-live-status" role="status" data-testid="live-steer-status">
                      {steerStatus}
                    </p>
                  ) : null}
                </section>
              ) : null}

              <section
                className="sb-live-card"
                aria-label="Approval inbox"
                data-testid="live-approval-inbox"
              >
                <h2 id={LIVE_APPROVAL_HEADING_ID} tabIndex={-1}>
                  Approval inbox
                </h2>
                <p className="sb-live-hint" data-testid="live-approval-note">
                  Pending approvals for the connected project. Reading the inbox never authorizes
                  anything; approving or denying needs an explicit confirmation with the expected
                  scope hash.
                </p>
                <div className="sb-live-actions">
                  <button
                    type="button"
                    className="sb-live-button"
                    data-testid="live-approval-load"
                    ref={approvalFallbackRef}
                    disabled={approvalLoadBusy}
                    onClick={() => {
                      void loadApprovals();
                    }}
                  >
                    Load pending approvals
                  </button>
                </div>
                {approvalList === null ? (
                  <p className="sb-live-empty" data-testid="live-approval-empty">
                    No pending approvals loaded.
                  </p>
                ) : approvalList.approvals.length === 0 ? (
                  <p className="sb-live-empty" data-testid="live-approval-empty">
                    No pending approvals in this project.
                  </p>
                ) : (
                  <ul className="sb-live-approvals" data-testid="live-approval-list">
                    {approvalList.approvals.map((approval) => (
                      <li
                        key={approval.approval_id}
                        className="sb-live-approval"
                        data-testid={`live-approval-${approval.approval_id}`}
                      >
                        <span className="sb-live-task-head">
                          <code className="sb-live-task-id">{approval.approval_id}</code>
                          <span className="sb-live-conn-state">
                            <span className="ph ph-shield-check" aria-hidden="true" />
                            {approval.status}
                          </span>
                        </span>
                        <span className="sb-live-task-meta">
                          Project {approval.project_id} · Task{' '}
                          {approval.task_id.length > 0 ? approval.task_id : 'project scope'} · Tool{' '}
                          {approval.tool} · Operation {approval.operation} · Target{' '}
                          {approval.target} · Risk {approval.risk}
                        </span>
                        <span className="sb-live-task-meta">
                          Credential scope:{' '}
                          {approval.credential_scope.length === 0
                            ? 'none'
                            : approval.credential_scope.join(', ')}{' '}
                          · One-time: {approval.one_time ? 'yes' : 'no'} · Created{' '}
                          {formatLiveTimestamp(approval.created_at)} ·{' '}
                          {approval.expires_at === null
                            ? 'No expiry'
                            : `Expires ${formatLiveTimestamp(approval.expires_at)}`}
                        </span>
                        <span className="sb-live-task-meta">
                          Scope hash <code>{approval.scope_hash}</code> · Decided{' '}
                          {approval.decided_at === null
                            ? 'None'
                            : formatLiveTimestamp(approval.decided_at)}{' '}
                          · Decided by {approval.decided_by === null ? 'None' : approval.decided_by}
                        </span>
                        <pre
                          className="sb-live-approval-parameters"
                          data-testid={`live-approval-parameters-${approval.approval_id}`}
                        >
                          {formatApprovalParameters(approval.parameters)}
                        </pre>
                        <div className="sb-live-actions">
                          <button
                            type="button"
                            className="sb-live-button"
                            data-testid={`live-approval-approve-${approval.approval_id}`}
                            disabled={approvalBusy}
                            onClick={(event) => {
                              approvalTriggerRef.current = event.currentTarget;
                              reviewApproval(approval, 'approve');
                            }}
                          >
                            Approve approval
                          </button>
                          <button
                            type="button"
                            className="sb-live-button"
                            data-testid={`live-approval-deny-${approval.approval_id}`}
                            disabled={approvalBusy}
                            onClick={(event) => {
                              approvalTriggerRef.current = event.currentTarget;
                              reviewApproval(approval, 'deny');
                            }}
                          >
                            Deny approval
                          </button>
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
                {approvalList?.truncated ? (
                  <p className="sb-live-hint" data-testid="live-approval-list-truncated">
                    The inbox is capped at {LIVE_APPROVAL_LIST_LIMIT} pending approvals; more may
                    exist.
                  </p>
                ) : null}
                {pendingApproval !== null ? (
                  <div
                    className="sb-live-confirm"
                    role="group"
                    aria-label="Confirm approval decision"
                    data-testid="live-approval-confirm-panel"
                  >
                    <p data-testid="live-approval-confirm-text">
                      {pendingApproval.decision === 'approve' ? 'Approve' : 'Deny'} approval{' '}
                      <code>{pendingApproval.approvalId}</code> in project{' '}
                      <code>{connectedProject}</code> with expected scope hash{' '}
                      <code>{pendingApproval.scopeHash}</code>? This sends one decision request to
                      the product API.
                    </p>
                    <div className="sb-live-actions">
                      <button
                        type="button"
                        className="sb-live-primary"
                        data-testid="live-approval-confirm"
                        ref={approvalConfirmRef}
                        aria-disabled={approvalBusy}
                        onClick={() => {
                          void confirmApproval();
                        }}
                      >
                        Confirm approval decision
                      </button>
                      <button
                        type="button"
                        className="sb-live-button"
                        data-testid="live-approval-close"
                        aria-disabled={approvalBusy}
                        onClick={closeApprovalConfirm}
                      >
                        Close confirmation
                      </button>
                    </div>
                  </div>
                ) : null}
                {approvalError !== null ? (
                  <div className="sb-live-banner" role="alert" data-testid="live-approval-error">
                    <span className="ph ph-warning-circle" aria-hidden="true" />
                    <span>{approvalError}</span>
                  </div>
                ) : null}
                {approvalStatus !== null ? (
                  <p className="sb-live-status" role="status" data-testid="live-approval-status">
                    {approvalStatus}
                  </p>
                ) : null}
              </section>

              <section
                className="sb-live-card"
                aria-label="Route scope"
                data-testid="live-route-scope"
              >
                <h2>Route scope</h2>
                <p className="sb-live-hint" data-testid="live-route-scope-note">
                  Stored model/effort route-scope settings for the connected project. Loading,
                  setting, clearing and pin-approval requests are explicit; each write needs an
                  explicit confirmation.
                </p>
                <div className="sb-live-actions">
                  <button
                    type="button"
                    className="sb-live-button"
                    data-testid="live-route-scope-load"
                    ref={routeScopeFallbackRef}
                    disabled={routeScopeLoadBusy}
                    onClick={() => {
                      void loadRouteScope();
                    }}
                  >
                    Load route scope
                  </button>
                </div>
                {routeScopeList === null ? (
                  <p className="sb-live-empty" data-testid="live-route-scope-empty">
                    No route scope loaded.
                  </p>
                ) : routeScopeList.settings.length === 0 ? (
                  <p className="sb-live-empty" data-testid="live-route-scope-empty">
                    No route scope settings in this project.
                  </p>
                ) : (
                  <ul className="sb-live-approvals" data-testid="live-route-scope-list">
                    {routeScopeList.settings.map((setting) => (
                      <li
                        key={`${setting.scope}:${setting.scope_ref}`}
                        className="sb-live-approval"
                        data-testid={`live-route-scope-setting-${setting.scope}-${setting.scope_ref}`}
                      >
                        <span className="sb-live-task-head">
                          <code className="sb-live-task-id">
                            {setting.scope}:{setting.scope_ref}
                          </code>
                          <span className="sb-live-conn-state">
                            <span className="ph ph-shield-check" aria-hidden="true" />
                            {setting.route_mode}
                          </span>
                        </span>
                        <span className="sb-live-task-meta">
                          Scope {setting.scope} · Scope ref {setting.scope_ref} · Route mode{' '}
                          {setting.route_mode} · Policy {setting.policy} · Local only{' '}
                          {setting.local_only ? 'true' : 'false'}
                        </span>
                        <span className="sb-live-task-meta">
                          Allowed providers{' '}
                          {setting.allowed_providers === null
                            ? 'None'
                            : setting.allowed_providers.length === 0
                              ? 'Empty list'
                              : setting.allowed_providers.join(', ')}{' '}
                          · Pinned provider {setting.pinned_provider ?? 'None'} · Pinned model{' '}
                          {setting.pinned_model ?? 'None'} · Paid fallback authorized{' '}
                          {setting.paid_fallback_authorized === null
                            ? 'None'
                            : setting.paid_fallback_authorized
                              ? 'true'
                              : 'false'}{' '}
                          · Updated {formatLiveTimestamp(setting.updated_at)}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
                {routeScopeList?.truncated ? (
                  <p className="sb-live-hint" data-testid="live-route-scope-list-truncated">
                    The route-scope listing is capped at {LIVE_ROUTE_SCOPE_LIST_LIMIT} settings;
                    more may exist.
                  </p>
                ) : null}

                <h3>Set route scope</h3>
                <form
                  className="sb-live-form"
                  data-testid="live-route-scope-set-form"
                  onSubmit={(event) => {
                    event.preventDefault();
                    routeScopeTriggerRef.current = routeScopeSetTriggerRef.current;
                    reviewRouteScopeSet();
                  }}
                >
                  <label className="sb-live-field">
                    <span>Scope</span>
                    <select
                      name="route-scope-set-scope"
                      data-testid="live-route-scope-set-scope"
                      value={routeScopeSetScope}
                      onChange={(event) =>
                        setRouteScopeSetScope(event.target.value as LiveRouteScopeScope)
                      }
                    >
                      {LIVE_ROUTE_SCOPES.map((scope) => (
                        <option key={scope} value={scope}>
                          {scope}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="sb-live-field">
                    <span>Scope reference</span>
                    <input
                      type="text"
                      name="route-scope-set-scope-ref"
                      data-testid="live-route-scope-set-scope-ref"
                      value={routeScopeSetRefInput}
                      autoComplete="off"
                      spellCheck={false}
                      aria-invalid={routeScopeInvalidField === 'set-scope-ref' ? true : undefined}
                      aria-describedby={
                        routeScopeInvalidField === 'set-scope-ref'
                          ? 'live-route-scope-error'
                          : undefined
                      }
                      onChange={(event) => setRouteScopeSetRefInput(event.target.value)}
                    />
                  </label>
                  <label className="sb-live-field">
                    <span>Route mode</span>
                    <select
                      name="route-scope-set-mode"
                      data-testid="live-route-scope-set-mode"
                      value={routeScopeSetMode}
                      onChange={(event) =>
                        setRouteScopeSetMode(event.target.value as LiveRouteScopeMode)
                      }
                    >
                      {LIVE_ROUTE_MODES.map((mode) => (
                        <option key={mode} value={mode}>
                          {mode}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="sb-live-field">
                    <span>Policy</span>
                    <select
                      name="route-scope-set-policy"
                      data-testid="live-route-scope-set-policy"
                      value={routeScopeSetPolicy}
                      onChange={(event) =>
                        setRouteScopeSetPolicy(event.target.value as LiveRouteScopePolicy)
                      }
                    >
                      {LIVE_ROUTE_POLICIES.map((policy) => (
                        <option key={policy} value={policy}>
                          {policy}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="sb-live-field">
                    <span>Local only</span>
                    <input
                      type="checkbox"
                      name="route-scope-set-local-only"
                      data-testid="live-route-scope-set-local-only"
                      checked={routeScopeSetLocalOnly}
                      onChange={(event) => setRouteScopeSetLocalOnly(event.target.checked)}
                    />
                  </label>
                  <label className="sb-live-field">
                    <span>Allowed providers (optional, comma-separated)</span>
                    <input
                      type="text"
                      name="route-scope-set-allowed-providers"
                      data-testid="live-route-scope-set-allowed-providers"
                      value={routeScopeSetAllowedInput}
                      autoComplete="off"
                      spellCheck={false}
                      aria-invalid={
                        routeScopeInvalidField === 'set-allowed-providers' ? true : undefined
                      }
                      aria-describedby={
                        routeScopeInvalidField === 'set-allowed-providers'
                          ? 'live-route-scope-error'
                          : undefined
                      }
                      onChange={(event) => setRouteScopeSetAllowedInput(event.target.value)}
                    />
                  </label>
                  <label className="sb-live-field">
                    <span>Pinned provider (optional)</span>
                    <input
                      type="text"
                      name="route-scope-set-pinned-provider"
                      data-testid="live-route-scope-set-pinned-provider"
                      value={routeScopeSetPinnedProviderInput}
                      autoComplete="off"
                      spellCheck={false}
                      aria-invalid={
                        routeScopeInvalidField === 'set-pinned-provider' ? true : undefined
                      }
                      aria-describedby={
                        routeScopeInvalidField === 'set-pinned-provider'
                          ? 'live-route-scope-error'
                          : undefined
                      }
                      onChange={(event) => setRouteScopeSetPinnedProviderInput(event.target.value)}
                    />
                  </label>
                  <label className="sb-live-field">
                    <span>Pinned model (optional)</span>
                    <input
                      type="text"
                      name="route-scope-set-pinned-model"
                      data-testid="live-route-scope-set-pinned-model"
                      value={routeScopeSetPinnedModelInput}
                      autoComplete="off"
                      spellCheck={false}
                      aria-invalid={
                        routeScopeInvalidField === 'set-pinned-model' ? true : undefined
                      }
                      aria-describedby={
                        routeScopeInvalidField === 'set-pinned-model'
                          ? 'live-route-scope-error'
                          : undefined
                      }
                      onChange={(event) => setRouteScopeSetPinnedModelInput(event.target.value)}
                    />
                  </label>
                  <label className="sb-live-field">
                    <span>Paid fallback authorized (optional)</span>
                    <select
                      name="route-scope-set-paid-fallback"
                      data-testid="live-route-scope-set-paid-fallback"
                      value={routeScopeSetPaidFallback}
                      onChange={(event) =>
                        setRouteScopeSetPaidFallback(
                          event.target.value as RouteScopePaidFallbackOption,
                        )
                      }
                    >
                      <option value="absent">Absent</option>
                      <option value="true">true</option>
                      <option value="false">false</option>
                    </select>
                  </label>
                  <label className="sb-live-field">
                    <span>Approval id (optional)</span>
                    <input
                      type="text"
                      name="route-scope-set-approval-id"
                      data-testid="live-route-scope-set-approval-id"
                      value={routeScopeSetApprovalInput}
                      autoComplete="off"
                      spellCheck={false}
                      aria-invalid={routeScopeInvalidField === 'set-approval-id' ? true : undefined}
                      aria-describedby={
                        routeScopeInvalidField === 'set-approval-id'
                          ? 'live-route-scope-error'
                          : undefined
                      }
                      onChange={(event) => setRouteScopeSetApprovalInput(event.target.value)}
                    />
                  </label>
                  <div className="sb-live-actions">
                    <button
                      type="submit"
                      className="sb-live-primary"
                      data-testid="live-route-scope-set-review"
                      ref={routeScopeSetTriggerRef}
                      disabled={routeScopeBusy}
                    >
                      Review set route scope
                    </button>
                    <button
                      type="button"
                      className="sb-live-button"
                      data-testid="live-route-scope-pin-request-set"
                      disabled={routeScopeBusy}
                      onClick={(event) => {
                        routeScopeTriggerRef.current = event.currentTarget;
                        reviewPinApproval('set');
                      }}
                    >
                      Request pin approval
                    </button>
                  </div>
                </form>
                {pendingRouteScopeSet !== null ? (
                  <div
                    className="sb-live-confirm"
                    role="group"
                    aria-label="Confirm route scope set"
                    data-testid="live-route-scope-set-confirm-panel"
                  >
                    <p data-testid="live-route-scope-set-confirm-text">
                      Set route scope in project <code>{connectedProject}</code>: scope{' '}
                      <code>{pendingRouteScopeSet.scope}</code>, scope_ref{' '}
                      <code>{pendingRouteScopeSet.scopeRef}</code>, route_mode{' '}
                      <code>{pendingRouteScopeSet.routeMode}</code>, policy{' '}
                      <code>{pendingRouteScopeSet.policy}</code>, local_only{' '}
                      <code>{pendingRouteScopeSet.localOnly ? 'true' : 'false'}</code>,
                      allowed_providers{' '}
                      <code>{routeScopeProvidersText(pendingRouteScopeSet.allowedProviders)}</code>,
                      pinned_provider{' '}
                      <code>{routeScopeTokenText(pendingRouteScopeSet.pinnedProvider)}</code>,
                      pinned_model{' '}
                      <code>{routeScopeTokenText(pendingRouteScopeSet.pinnedModel)}</code>,
                      paid_fallback_authorized{' '}
                      <code>
                        {routeScopeBooleanText(pendingRouteScopeSet.paidFallbackAuthorized)}
                      </code>
                      , approval_id{' '}
                      <code>{pendingRouteScopeSet.approvalId ?? 'Not sent (omitted)'}</code>? This
                      sends one route-scope set request to the product API.
                    </p>
                    <div className="sb-live-actions">
                      <button
                        type="button"
                        className="sb-live-primary"
                        data-testid="live-route-scope-set-confirm"
                        ref={routeScopeConfirmRef}
                        aria-disabled={routeScopeBusy}
                        onClick={() => {
                          void confirmRouteScopeSet();
                        }}
                      >
                        Confirm set route scope
                      </button>
                      <button
                        type="button"
                        className="sb-live-button"
                        data-testid="live-route-scope-set-close"
                        aria-disabled={routeScopeBusy}
                        onClick={closeRouteScopeGate}
                      >
                        Close confirmation
                      </button>
                    </div>
                  </div>
                ) : null}

                <h3>Clear route scope</h3>
                <form
                  className="sb-live-form"
                  data-testid="live-route-scope-clear-form"
                  onSubmit={(event) => {
                    event.preventDefault();
                    routeScopeTriggerRef.current = routeScopeClearTriggerRef.current;
                    reviewRouteScopeClear();
                  }}
                >
                  <label className="sb-live-field">
                    <span>Scope</span>
                    <select
                      name="route-scope-clear-scope"
                      data-testid="live-route-scope-clear-scope"
                      value={routeScopeClearScope}
                      onChange={(event) =>
                        setRouteScopeClearScope(event.target.value as LiveRouteScopeScope)
                      }
                    >
                      {LIVE_ROUTE_SCOPES.map((scope) => (
                        <option key={scope} value={scope}>
                          {scope}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="sb-live-field">
                    <span>Scope reference</span>
                    <input
                      type="text"
                      name="route-scope-clear-scope-ref"
                      data-testid="live-route-scope-clear-scope-ref"
                      value={routeScopeClearRefInput}
                      autoComplete="off"
                      spellCheck={false}
                      aria-invalid={routeScopeInvalidField === 'clear-scope-ref' ? true : undefined}
                      aria-describedby={
                        routeScopeInvalidField === 'clear-scope-ref'
                          ? 'live-route-scope-error'
                          : undefined
                      }
                      onChange={(event) => setRouteScopeClearRefInput(event.target.value)}
                    />
                  </label>
                  <label className="sb-live-field">
                    <span>Approval id (optional)</span>
                    <input
                      type="text"
                      name="route-scope-clear-approval-id"
                      data-testid="live-route-scope-clear-approval-id"
                      value={routeScopeClearApprovalInput}
                      autoComplete="off"
                      spellCheck={false}
                      aria-invalid={
                        routeScopeInvalidField === 'clear-approval-id' ? true : undefined
                      }
                      aria-describedby={
                        routeScopeInvalidField === 'clear-approval-id'
                          ? 'live-route-scope-error'
                          : undefined
                      }
                      onChange={(event) => setRouteScopeClearApprovalInput(event.target.value)}
                    />
                  </label>
                  <div className="sb-live-actions">
                    <button
                      type="submit"
                      className="sb-live-primary"
                      data-testid="live-route-scope-clear-review"
                      ref={routeScopeClearTriggerRef}
                      disabled={routeScopeBusy}
                    >
                      Review clear route scope
                    </button>
                    <button
                      type="button"
                      className="sb-live-button"
                      data-testid="live-route-scope-pin-request-clear"
                      disabled={routeScopeBusy}
                      onClick={(event) => {
                        routeScopeTriggerRef.current = event.currentTarget;
                        reviewPinApproval('clear');
                      }}
                    >
                      Request pin approval
                    </button>
                  </div>
                </form>
                {pendingRouteScopeClear !== null ? (
                  <div
                    className="sb-live-confirm"
                    role="group"
                    aria-label="Confirm route scope clear"
                    data-testid="live-route-scope-clear-confirm-panel"
                  >
                    <p data-testid="live-route-scope-clear-confirm-text">
                      Clear route scope in project <code>{connectedProject}</code>: scope{' '}
                      <code>{pendingRouteScopeClear.scope}</code>, scope_ref{' '}
                      <code>{pendingRouteScopeClear.scopeRef}</code>, approval_id{' '}
                      <code>{pendingRouteScopeClear.approvalId ?? 'Not sent (omitted)'}</code>? This
                      sends one route-scope clear request to the product API.
                    </p>
                    <div className="sb-live-actions">
                      <button
                        type="button"
                        className="sb-live-primary"
                        data-testid="live-route-scope-clear-confirm"
                        ref={routeScopeConfirmRef}
                        aria-disabled={routeScopeBusy}
                        onClick={() => {
                          void confirmRouteScopeClear();
                        }}
                      >
                        Confirm clear route scope
                      </button>
                      <button
                        type="button"
                        className="sb-live-button"
                        data-testid="live-route-scope-clear-close"
                        aria-disabled={routeScopeBusy}
                        onClick={closeRouteScopeGate}
                      >
                        Close confirmation
                      </button>
                    </div>
                  </div>
                ) : null}

                {pendingPinApproval !== null ? (
                  <div
                    className="sb-live-confirm"
                    role="group"
                    aria-label="Confirm pin approval request"
                    data-testid="live-route-scope-pin-confirm-panel"
                  >
                    <p data-testid="live-route-scope-pin-confirm-text">
                      Request pin approval in project <code>{connectedProject}</code>: action{' '}
                      <code>{pendingPinApproval.action}</code>, scope{' '}
                      <code>{pendingPinApproval.scope}</code>, scope_ref{' '}
                      <code>{pendingPinApproval.scopeRef}</code>
                      {pendingPinApproval.action === 'set' ? (
                        <>
                          , pinned_provider{' '}
                          <code>{pendingPinApproval.pinnedProvider ?? 'null'}</code>, pinned_model{' '}
                          <code>{pendingPinApproval.pinnedModel ?? 'null'}</code>
                        </>
                      ) : null}
                      ? This sends one route-scope pin-approval request to the product API.
                    </p>
                    <div className="sb-live-actions">
                      <button
                        type="button"
                        className="sb-live-primary"
                        data-testid="live-route-scope-pin-confirm"
                        ref={routeScopeConfirmRef}
                        aria-disabled={routeScopeBusy}
                        onClick={() => {
                          void confirmPinApproval();
                        }}
                      >
                        Confirm pin approval request
                      </button>
                      <button
                        type="button"
                        className="sb-live-button"
                        data-testid="live-route-scope-pin-close"
                        aria-disabled={routeScopeBusy}
                        onClick={closeRouteScopeGate}
                      >
                        Close confirmation
                      </button>
                    </div>
                  </div>
                ) : null}

                {routeScopePendingApprovalId !== null ? (
                  <p className="sb-live-hint" data-testid="live-route-scope-pin-approval-id">
                    Pending approval id <code>{routeScopePendingApprovalId}</code>
                  </p>
                ) : null}
                {routeScopeError !== null ? (
                  <div
                    className="sb-live-banner"
                    role="alert"
                    data-testid="live-route-scope-error"
                    id={routeScopeInvalidField !== null ? 'live-route-scope-error' : undefined}
                  >
                    <span className="ph ph-warning-circle" aria-hidden="true" />
                    <span>{routeScopeError}</span>
                  </div>
                ) : null}
                {routeScopeStatus !== null ? (
                  <p className="sb-live-status" role="status" data-testid="live-route-scope-status">
                    {routeScopeStatus}
                  </p>
                ) : null}
              </section>

              <section
                className="sb-live-card"
                aria-label="Extensions"
                data-testid="live-extensions"
                data-live-source="live"
              >
                <h2>Extensions</h2>
                <p className="sb-live-hint" data-testid="live-extensions-note">
                  Live read-only extension metadata for the connected project, separate from the
                  fixture Extensions view. Loading is explicit and never polls. Installing,
                  reviewing, activating, deactivating and revoking run through the{' '}
                  <code>impkeeper extension</code> operator command.
                </p>
                <div className="sb-live-actions">
                  <button
                    type="button"
                    className="sb-live-button"
                    data-testid="live-extensions-load"
                    disabled={extensionsLoadBusy}
                    onClick={() => {
                      void loadExtensions();
                    }}
                  >
                    Load extensions
                  </button>
                </div>
                {extensionsLoadBusy ? (
                  <p className="sb-live-empty" role="status" data-testid="live-extensions-loading">
                    Loading extensions…
                  </p>
                ) : null}
                {extensionsList === null ? (
                  <p className="sb-live-empty" data-testid="live-extensions-empty">
                    No extensions loaded.
                  </p>
                ) : extensionsList.extensions.length === 0 ? (
                  <p className="sb-live-empty" data-testid="live-extensions-empty">
                    No extensions installed for this project.
                  </p>
                ) : (
                  <ul className="sb-live-approvals" data-testid="live-extensions-list">
                    {extensionsList.extensions.map((extension) => (
                      <li
                        key={`${extension.extension_id}:${extension.version}:${extension.install_scope}`}
                        className="sb-live-approval"
                        data-testid={`live-extension-${extension.extension_id}-${extension.version}-${extension.install_scope}`}
                      >
                        <span className="sb-live-task-head">
                          <code className="sb-live-task-id">
                            {extension.extension_id}@{extension.version}
                          </code>
                          <span className="sb-live-conn-state">
                            <span className="ph ph-puzzle-piece" aria-hidden="true" />
                            {extension.extension_type}
                          </span>
                        </span>
                        <span className="sb-live-task-meta">
                          Name {extension.name} · Install scope {extension.install_scope} · Install
                          state {extension.install_state} · Review {extension.review_state} ·
                          Project activation {extension.project_activation_state}
                        </span>
                        <span className="sb-live-task-meta">
                          Permission digest <code>{extension.permission_digest}</code>
                        </span>
                        <span className="sb-live-task-meta">
                          Credentials{' '}
                          {extension.credential_names.length === 0
                            ? 'None'
                            : extension.credential_names.join(', ')}{' '}
                          · Requested permissions{' '}
                          {extension.requested_permissions.length === 0
                            ? 'None'
                            : extension.requested_permissions
                                .map((permission) => `${permission.kind}: ${permission.target}`)
                                .join(', ')}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
                {extensionsList?.truncated ? (
                  <p className="sb-live-hint" data-testid="live-extensions-truncated">
                    The extension listing is capped at {LIVE_EXTENSIONS_LIMIT} rows; more may exist.
                  </p>
                ) : null}
                {extensionsStale ? (
                  <p className="sb-live-hint" role="status" data-testid="live-extensions-stale">
                    The last refresh failed; the extension rows shown may be stale.
                  </p>
                ) : null}
                {extensionsError !== null ? (
                  <div className="sb-live-banner" role="alert" data-testid="live-extensions-error">
                    <span className="ph ph-warning-circle" aria-hidden="true" />
                    <span>{extensionsError}</span>
                  </div>
                ) : null}
              </section>

              <section
                className="sb-live-card"
                aria-label="Emergency stop"
                data-testid="live-emergency-stop"
              >
                <h2 id={LIVE_EMERGENCY_HEADING_ID} tabIndex={-1}>
                  Emergency stop
                </h2>
                <p className="sb-live-hint" data-testid="live-emergency-note">
                  Instance-global emergency stop and its project-filtered report. Reading the state
                  and report needs only the connected owner session; activating or releasing needs
                  an explicit confirmation.
                </p>
                <div className="sb-live-actions">
                  <button
                    type="button"
                    className="sb-live-button"
                    data-testid="live-emergency-load"
                    ref={emergencyFallbackRef}
                    disabled={emergencyLoadBusy || emergencyBusy}
                    onClick={() => {
                      void loadEmergencyStop();
                    }}
                  >
                    Load emergency stop
                  </button>
                </div>
                {emergencyState === null ? (
                  <p className="sb-live-empty" data-testid="live-emergency-empty">
                    No emergency stop loaded.
                  </p>
                ) : (
                  <dl className="sb-live-facts" data-testid="live-emergency-state">
                    <dt>Active</dt>
                    <dd data-testid="live-emergency-active">
                      {emergencyState.active ? 'Active' : 'Inactive'}
                    </dd>
                    <dt>Version</dt>
                    <dd data-testid="live-emergency-version">{emergencyState.version}</dd>
                    <dt>Stop epoch</dt>
                    <dd data-testid="live-emergency-epoch">{emergencyState.stop_epoch}</dd>
                    <dt>Last actor</dt>
                    <dd data-testid="live-emergency-actor">
                      {emergencyState.last_actor === '' ? 'None' : emergencyState.last_actor}
                    </dd>
                    <dt>Activated</dt>
                    <dd data-testid="live-emergency-activated">
                      {emergencyState.activated_at === null
                        ? 'None'
                        : formatLiveTimestamp(emergencyState.activated_at)}
                    </dd>
                    <dt>Released</dt>
                    <dd data-testid="live-emergency-released">
                      {emergencyState.released_at === null
                        ? 'None'
                        : formatLiveTimestamp(emergencyState.released_at)}
                    </dd>
                    <dt>Updated</dt>
                    <dd data-testid="live-emergency-updated">
                      {formatLiveTimestamp(emergencyState.updated_at)}
                    </dd>
                  </dl>
                )}
                {emergencyReport !== null ? (
                  <div data-testid="live-emergency-report">
                    <h3>Halted tasks</h3>
                    {emergencyReport.report.halted_tasks.length === 0 ? (
                      <p className="sb-live-empty" data-testid="live-emergency-halted-tasks-empty">
                        No halted tasks in this report.
                      </p>
                    ) : (
                      <ul data-testid="live-emergency-halted-tasks">
                        {emergencyReport.report.halted_tasks.map((task) => (
                          <li
                            key={emergencyTaskKey(task)}
                            data-testid={`live-emergency-task-${task.project_id}-${task.task_id}`}
                          >
                            <code>{emergencyTaskLabel(task)}</code> status {task.status}, wait
                            reason {task.wait_reason ?? 'None'}, released{' '}
                            {task.released ? 'Yes' : 'No'}, uncertain effect{' '}
                            {task.uncertain_effect ? 'Yes' : 'No'}
                          </li>
                        ))}
                      </ul>
                    )}
                    <h3>Halted triggers</h3>
                    {emergencyReport.report.halted_triggers.length === 0 ? (
                      <p
                        className="sb-live-empty"
                        data-testid="live-emergency-halted-triggers-empty"
                      >
                        No halted triggers in this report.
                      </p>
                    ) : (
                      <ul data-testid="live-emergency-halted-triggers">
                        {emergencyReport.report.halted_triggers.map((trigger) => (
                          <li key={`${trigger.project_id}-${trigger.trigger_id}`}>
                            <code>
                              {trigger.project_id}/{trigger.trigger_id}
                            </code>
                          </li>
                        ))}
                      </ul>
                    )}
                    <h3>Uncertain effects</h3>
                    {emergencyReport.report.uncertain_effects.length === 0 ? (
                      <p
                        className="sb-live-empty"
                        data-testid="live-emergency-uncertain-effects-empty"
                      >
                        No uncertain effects in this report.
                      </p>
                    ) : (
                      <ul data-testid="live-emergency-uncertain-effects">
                        {emergencyReport.report.uncertain_effects.map((effect) => (
                          <li
                            key={`${effect.project_id}-${effect.task_id}-${effect.idem_key}-${effect.effect_id}`}
                          >
                            <code>
                              {effect.project_id}/{effect.task_id}
                            </code>{' '}
                            idem key {effect.idem_key}, effect {effect.effect_id}
                          </li>
                        ))}
                      </ul>
                    )}
                    {emergencyReport.report.truncated ? (
                      <p className="sb-live-hint" data-testid="live-emergency-truncated">
                        Report truncated at {LIVE_EMERGENCY_REPORT_LIMIT} entries per list.
                      </p>
                    ) : null}
                  </div>
                ) : null}
                {emergencyState !== null ? (
                  <div className="sb-live-actions">
                    <button
                      type="button"
                      className="sb-live-button"
                      data-testid="live-emergency-activate"
                      ref={emergencyTriggerRef}
                      disabled={emergencyBusy}
                      onClick={reviewEmergencyActivate}
                    >
                      Activate emergency stop
                    </button>
                    {emergencyState.active ? (
                      <button
                        type="button"
                        className="sb-live-button"
                        data-testid="live-emergency-review-release"
                        ref={emergencyReleaseTriggerRef}
                        disabled={emergencyBusy}
                        onClick={reviewEmergencyRelease}
                      >
                        Release emergency stop
                      </button>
                    ) : null}
                  </div>
                ) : null}
                {emergencyState !== null && emergencyState.active && emergencyReport !== null ? (
                  <fieldset className="sb-live-fieldset" data-testid="live-emergency-selection">
                    <legend>Halted tasks to release (optional)</legend>
                    <p className="sb-live-hint" data-testid="live-emergency-selection-hint">
                      Select up to {LIVE_EMERGENCY_MAX_SELECTED} halted tasks from the loaded
                      report. With no selection only the global state is released and every halted
                      task stays halted.
                    </p>
                    {emergencyReport.report.halted_tasks
                      .filter((task) => !task.released)
                      .map((task) => (
                        <label key={emergencyTaskKey(task)} className="sb-live-check">
                          <input
                            type="checkbox"
                            data-testid={`live-emergency-select-${task.project_id}-${task.task_id}`}
                            checked={emergencySelectedKeys.includes(emergencyTaskKey(task))}
                            onChange={() => toggleEmergencyTask(emergencyTaskKey(task))}
                          />
                          <span>{emergencyTaskLabel(task)}</span>
                        </label>
                      ))}
                  </fieldset>
                ) : null}
                {pendingEmergencyActivate ? (
                  <div
                    className="sb-live-confirm"
                    role="group"
                    aria-label="Confirm emergency stop activation"
                    data-testid="live-emergency-activate-panel"
                  >
                    <p data-testid="live-emergency-activate-text">
                      Activate the instance-global emergency stop? This halts tasks across the
                      instance for the connected session in project <code>{connectedProject}</code>{' '}
                      and sends one activation request to the product API.
                    </p>
                    <div className="sb-live-actions">
                      <button
                        type="button"
                        className="sb-live-primary"
                        data-testid="live-emergency-activate-confirm"
                        ref={emergencyConfirmRef}
                        aria-disabled={emergencyBusy}
                        onClick={() => {
                          void confirmEmergencyActivate();
                        }}
                      >
                        Confirm activate emergency stop
                      </button>
                      <button
                        type="button"
                        className="sb-live-button"
                        data-testid="live-emergency-activate-close"
                        aria-disabled={emergencyBusy}
                        onClick={closeEmergencyConfirm}
                      >
                        Close confirmation
                      </button>
                    </div>
                  </div>
                ) : null}
                {pendingEmergencyRelease !== null ? (
                  <div
                    className="sb-live-confirm"
                    role="group"
                    aria-label="Confirm emergency stop release"
                    data-testid="live-emergency-release-panel"
                  >
                    <p data-testid="live-emergency-release-text">
                      Release the instance-global emergency stop in project{' '}
                      <code>{connectedProject}</code> at expected version{' '}
                      <code>{pendingEmergencyRelease.expectedVersion}</code> with selected tasks{' '}
                      <code>
                        {pendingEmergencyRelease.selected.length === 0
                          ? 'none'
                          : pendingEmergencyRelease.selected
                              .map((item) => `${item.project_id}/${item.task_id}`)
                              .join(', ')}
                      </code>
                      ?{' '}
                      {pendingEmergencyRelease.selected.length === 0
                        ? 'Every halted task stays halted.'
                        : 'Only the selected halted tasks become eligible.'}{' '}
                      This sends one release request to the product API.
                    </p>
                    <div className="sb-live-actions">
                      <button
                        type="button"
                        className="sb-live-primary"
                        data-testid="live-emergency-release-confirm"
                        ref={emergencyConfirmRef}
                        aria-disabled={emergencyBusy}
                        onClick={() => {
                          void confirmEmergencyRelease();
                        }}
                      >
                        Confirm release
                      </button>
                      <button
                        type="button"
                        className="sb-live-button"
                        data-testid="live-emergency-release-close"
                        aria-disabled={emergencyBusy}
                        onClick={closeEmergencyConfirm}
                      >
                        Close confirmation
                      </button>
                    </div>
                  </div>
                ) : null}
                {emergencyError !== null ? (
                  <div className="sb-live-banner" role="alert" data-testid="live-emergency-error">
                    <span className="ph ph-warning-circle" aria-hidden="true" />
                    <span>{emergencyError}</span>
                  </div>
                ) : null}
                {emergencyStatus !== null ? (
                  <p className="sb-live-status" role="status" data-testid="live-emergency-status">
                    {emergencyStatus}
                  </p>
                ) : null}
              </section>
            </>
          }
        />
      )}
    </main>
  );
}
