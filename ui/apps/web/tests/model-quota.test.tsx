import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import {
  ModelDisplay,
  ModelQuotaDetailSection,
  QUOTA_USAGE_IMPRECISE_NOTE,
  QUOTA_USAGE_PAYLOAD_INVALID,
  QUOTA_USAGE_PRODUCT_API_CONTRACT_VERSION,
  UI_CONTRACT_VERSION,
  type QuotaUsageSnapshot,
} from '@impkeeper/design-system';
import { Shell } from '@impkeeper/design-system';
import { fixture } from '../src/fixtures';

afterEach(() => {
  cleanup();
  localStorage.clear();
  vi.useRealTimers();
});

const REFERENCE = 1_768_003_600;

function snapshot(overrides: Partial<QuotaUsageSnapshot> = {}): QuotaUsageSnapshot {
  return {
    scope: 'account',
    scope_ref: 'openai-work',
    window: 'session',
    window_label: '5h',
    label: 'reported',
    limit_value: 10_000,
    used_value: 300,
    reset_at: REFERENCE + 3_600,
    recorded_at: REFERENCE - 60,
    ...overrides,
  };
}

function displayWith(snapshots: unknown[]) {
  return {
    referenceUnixSeconds: REFERENCE,
    activeAccountId: 'openai-work',
    accounts: [
      {
        id: 'openai-work',
        label: 'Work',
        provider: 'OpenAI Codex',
        model: 'gpt-5-codex',
        routeClass: 'subscription',
        priceLabel: null,
      },
    ],
    quotaUsage: {
      contract_version: QUOTA_USAGE_PRODUCT_API_CONTRACT_VERSION,
      project_id: 'project-tidepool',
      snapshots,
      truncated: false,
    },
  };
}

describe('model quota display in the fixture shell', () => {
  it('renders the compact subscription chip in the task/session header and composer selector without any price', () => {
    render(<Shell fixture={fixture} />);
    expect(UI_CONTRACT_VERSION).toBe(46);
    const header = screen.getByTestId('session-model-header');
    expect(header.textContent).toContain('OpenAI Codex');
    expect(header.textContent).toContain('gpt-5-codex');
    expect(header.textContent).toContain('Work');
    const headerChip = screen.getByTestId('session-quota-chip');
    expect(headerChip.textContent).toBe('3% 5h used · 0.2% Weekly used');
    expect(headerChip.getAttribute('title')).toBe(QUOTA_USAGE_IMPRECISE_NOTE);
    expect(headerChip.getAttribute('aria-label')).toContain(
      'Quota usage: 3% 5h used · 0.2% Weekly used',
    );
    expect(headerChip.getAttribute('aria-label')).toContain('Below thresholds');
    expect(headerChip.getAttribute('aria-label')).toContain(QUOTA_USAGE_IMPRECISE_NOTE);
    expect(headerChip.getAttribute('data-quota-state')).toBe('usage');
    expect(headerChip.getAttribute('data-quota-tone')).toBe('normal');
    const icon = headerChip.querySelector('.ph');
    expect(icon?.getAttribute('aria-hidden')).toBe('true');
    expect(icon?.className).toContain('ph-gauge');

    const selector = screen.getByTestId('composer-model-selector');
    expect(within(selector).getByLabelText('Model and account')).toBeTruthy();
    expect(within(selector).getByTestId('composer-quota-chip').textContent).toBe(
      '3% 5h used · 0.2% Weekly used',
    );
    expect(selector.textContent).toContain('Local simulation');
    expect(selector.textContent).toContain('no model call');

    expect(screen.queryByTestId('session-model-price')).toBeNull();
    expect(screen.queryByTestId('composer-model-price')).toBeNull();
    const bodyText = document.body.textContent ?? '';
    expect(bodyText).not.toContain('$3.00');
    expect(bodyText).not.toContain('1M input');
    expect(screen.queryByTestId('model-detail-price')).toBeNull();

    const detail = screen.getByTestId('model-quota-detail');
    expect(detail.textContent).toContain('Reported · Provider-reported plan usage');
    expect(detail.textContent).toContain('2026-01-10 00:05 UTC');
    expect(detail.textContent).toContain('Reset at 2026-01-10 01:06 UTC');
    expect(detail.textContent).toContain(QUOTA_USAGE_IMPRECISE_NOTE);
    expect(within(detail).getByTestId('quota-window-session').textContent).toContain('3% 5h used');
    expect(within(detail).getByTestId('quota-window-weekly').textContent).toContain(
      '0.2% Weekly used',
    );
  });

  it('switches the active account windows and restores the fixture default on Reset scenario', () => {
    render(<Shell fixture={fixture} />);
    const select = screen.getByTestId('composer-model-select') as HTMLSelectElement;
    expect(select.options).toHaveLength(3);
    fireEvent.change(select, { target: { value: 'openai-personal' } });
    const headerChip = screen.getByTestId('session-quota-chip');
    expect(headerChip.textContent).toBe('92% 5h used · 100% Weekly used');
    expect(headerChip.getAttribute('data-quota-tone')).toBe('exhausted');
    expect(headerChip.querySelector('.ph')?.className).toContain('ph-prohibit');
    expect(headerChip.getAttribute('aria-label')).toContain('Move new work, Exhausted');
    const detail = screen.getByTestId('model-quota-detail');
    expect(within(detail).getByTestId('quota-window-weekly').textContent).toContain(
      'No reset recorded',
    );
    expect(screen.queryByTestId('session-model-price')).toBeNull();

    fireEvent.click(screen.getByText('Reset scenario'));
    expect(screen.getByTestId('session-quota-chip').textContent).toBe(
      '3% 5h used · 0.2% Weekly used',
    );
    expect((screen.getByTestId('composer-model-select') as HTMLSelectElement).value).toBe(
      'openai-work',
    );
  });

  it('shows the price display and no quota chip for the API-key route', () => {
    render(<Shell fixture={fixture} />);
    fireEvent.change(screen.getByTestId('composer-model-select'), {
      target: { value: 'anthropic-key' },
    });
    const price = screen.getByTestId('session-model-price');
    expect(price.textContent).toBe('$3.00 / 1M input · $15.00 / 1M output');
    expect(price.querySelector('.ph')?.getAttribute('aria-hidden')).toBe('true');
    expect(screen.getByTestId('composer-model-price').textContent).toBe(
      '$3.00 / 1M input · $15.00 / 1M output',
    );
    expect(screen.queryByTestId('session-quota-chip')).toBeNull();
    expect(screen.queryByTestId('composer-quota-chip')).toBeNull();
    expect(screen.queryByTestId('quota-window-list')).toBeNull();
    expect(screen.getByTestId('model-detail-price').textContent).toBe(
      'Price: $3.00 / 1M input · $15.00 / 1M output',
    );
    const detailSection = screen.getByTestId('model-quota-detail');
    expect(detailSection.getAttribute('aria-label')).toBe('Model route and price');
    expect(within(detailSection).getByRole('heading').textContent).toBe('Model route and price');
    expect(detailSection.textContent).toContain('price shown instead of plan quota usage');
    expect(document.body.textContent ?? '').not.toContain('quota unknown');
  });

  it('renders unknown, stale and expired snapshots as not current and never as zero', () => {
    const unknown = render(
      <ModelDisplay
        modelDisplay={displayWith([
          snapshot({ label: 'unknown', limit_value: null, used_value: null, reset_at: null }),
        ])}
        placement="header"
      />,
    );
    const unknownChip = unknown.getByTestId('session-quota-chip');
    expect(unknownChip.textContent).toBe('quota unknown');
    expect(unknownChip.textContent).not.toContain('0%');
    expect(unknownChip.getAttribute('data-quota-state')).toBe('unknown');
    cleanup();

    const stale = render(
      <ModelDisplay
        modelDisplay={displayWith([snapshot({ recorded_at: REFERENCE - 901 })])}
        placement="header"
      />,
    );
    expect(stale.getByTestId('session-quota-chip').textContent).toBe('quota stale');
    cleanup();

    const expired = render(
      <ModelDisplay
        modelDisplay={displayWith([snapshot({ reset_at: REFERENCE })])}
        placement="header"
      />,
    );
    expect(expired.getByTestId('session-quota-chip').textContent).toBe('quota reset passed');
    cleanup();

    const detail = render(
      <ModelQuotaDetailSection
        modelDisplay={displayWith([
          snapshot({
            window: 'weekly',
            window_label: 'Weekly',
            label: 'unknown',
            limit_value: null,
            used_value: null,
            reset_at: null,
          }),
        ])}
      />,
    );
    const row = detail.getByTestId('quota-window-weekly');
    expect(row.textContent).toContain('quota unknown');
    expect(row.textContent).toContain('Unknown · No plan usage measurement recorded');
    expect(row.textContent).toContain('No reset recorded');
    expect(row.textContent).toContain('2026-01-10 00:05 UTC');
    expect(row.textContent).not.toContain('0%');
  });

  it('renders the unknown, stale and reset-passed state matrix in the shell', () => {
    const cases = [
      {
        overrides: {
          label: 'unknown' as const,
          limit_value: null,
          used_value: null,
          reset_at: null,
        },
        chipText: 'quota unknown',
        state: 'unknown',
        status: 'unknown',
        statusLabel: 'Quota unknown',
      },
      {
        overrides: { recorded_at: REFERENCE - 901 },
        chipText: 'quota stale',
        state: 'stale',
        status: 'stale',
        statusLabel: 'Stale snapshot · not current',
      },
      {
        overrides: { reset_at: REFERENCE },
        chipText: 'quota reset passed',
        state: 'expired',
        status: 'expired',
        statusLabel: 'Reset passed · not current',
      },
    ];
    for (const entry of cases) {
      const variant = structuredClone(fixture);
      const display = variant.modelDisplay;
      expect(display?.quotaUsage).toBeTruthy();
      display!.quotaUsage!.snapshots = [snapshot(entry.overrides)];
      const view = render(<Shell fixture={variant} />);
      const chip = view.getByTestId('session-quota-chip');
      expect(chip.textContent).toBe(entry.chipText);
      expect(chip.getAttribute('data-quota-state')).toBe(entry.state);
      expect(chip.getAttribute('aria-label')).toContain(entry.chipText);
      expect(chip.getAttribute('aria-label')).toContain(QUOTA_USAGE_IMPRECISE_NOTE);
      const row = view.getByTestId('quota-window-session');
      expect(row.getAttribute('data-quota-status')).toBe(entry.status);
      expect(row.textContent).toContain(entry.statusLabel);
      expect(row.textContent).not.toContain('0%');
      cleanup();
    }
  });

  it('fails closed on a malformed quota payload without partial chip, price or window data', () => {
    const malformedDisplay = displayWith([{ ...snapshot(), extra: true }]);
    const view = render(<ModelDisplay modelDisplay={malformedDisplay} placement="composer" />);
    const alert = view.getByRole('alert');
    expect(alert.getAttribute('data-testid')).toBe('model-display-error');
    expect(alert.getAttribute('data-model-error')).toBe(QUOTA_USAGE_PAYLOAD_INVALID);
    expect(view.queryByTestId('composer-quota-chip')).toBeNull();
    expect(view.queryByTestId('composer-model-price')).toBeNull();
    expect(view.queryByTestId('composer-model-select')).toBeNull();
    expect(view.container.textContent).not.toContain('%');
    cleanup();

    const malformedDetail = render(<ModelQuotaDetailSection modelDisplay={malformedDisplay} />);
    expect(malformedDetail.getByRole('alert').getAttribute('data-model-error')).toBe(
      QUOTA_USAGE_PAYLOAD_INVALID,
    );
    expect(malformedDetail.queryByTestId('quota-window-list')).toBeNull();
    cleanup();

    const noDisplay = render(<ModelDisplay modelDisplay={null} placement="composer" />);
    expect(noDisplay.getByTestId('composer-model-empty').textContent).toContain(
      'No model display in this fixture.',
    );
    expect(noDisplay.queryByTestId('composer-quota-chip')).toBeNull();
  });
});
