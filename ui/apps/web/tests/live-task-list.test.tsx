import type { LiveTaskSummary } from '@impkeeper/design-system';
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { LiveTaskListSection } from '../../../packages/design-system/src/components/LiveTaskListSection';

const waiting: LiveTaskSummary = {
  task_id: 'task-wait',
  project_id: 'project-a',
  status: 'waiting',
  step: 1,
  version: 4,
  wait_reason: 'approval',
  updated_at: 1_000,
  resume_policy: 'manual',
  next_eligible_at: null,
  attempt: 1,
};

describe('LiveTaskListSection', () => {
  it('says that an approval wait resumes by itself instead of asking for a manual resume', () => {
    render(
      <LiveTaskListSection
        taskList={{
          contract_version: 18,
          project_id: 'project-a',
          tasks: [waiting],
          truncated: false,
        }}
        selectedTaskId={null}
        onSelect={() => {}}
      />,
    );
    const row = screen.getByTestId('live-task-task-wait').textContent;
    expect(row).toContain('Resumes when approved');
    expect(row).not.toContain('Manual resume');
  });
});
