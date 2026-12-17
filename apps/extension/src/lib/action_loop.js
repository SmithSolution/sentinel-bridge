// Sentinel Operator Bridge - Bounded Action Loop
// Enforces max steps, max duration, step-by-step approval, and dry-run execution safety

import { isOperatorArmed, DANGEROUS_ACTION_COMMANDS } from './security.js';
import { appendAuditLog } from './audit_log.js';

export class ActionLoop {
  constructor(config = {}) {
    this.maxSteps = Number(config.maxSteps) || 10;
    this.maxDurationMs = Number(config.maxDurationMs) || 60000;
    this.stepApproval = config.stepApproval !== undefined ? Boolean(config.stepApproval) : true;
    this.dryRun = Boolean(config.dryRun);
    this.executor = config.executor || null; // async (action, target, tabId) => result
    this.requestApproval = config.requestApproval || null; // async (action, target) => boolean
  }

  /**
   * Executes a sequence of planned actions within bounds
   * 
   * @param {Array<{ action: string, target?: any, reasoning?: string }>} plan
   * @param {Object} context - { state, tabId, signal, onStepUpdate }
   * @returns {Promise<{ status: string, executedSteps: number, results: Array<any>, error?: string }>}
   */
  async run(plan = [], context = {}) {
    const { state, tabId, signal, onStepUpdate } = context;
    const startTime = Date.now();
    const results = [];
    let stepCount = 0;

    if (!Array.isArray(plan) || plan.length === 0) {
      return { status: 'COMPLETED', executedSteps: 0, results: [] };
    }

    for (const step of plan) {
      // 1. Check Kill Switch
      if (state?.killSwitch || signal?.aborted) {
        await appendAuditLog({
          command: 'action_loop',
          source: 'action_loop',
          decision: 'KILL_SWITCH',
          details: 'Action loop halted due to kill switch or abort signal'
        });
        return {
          status: 'ABORTED',
          executedSteps: stepCount,
          results,
          error: 'Action loop halted by Kill Switch'
        };
      }

      // 2. Check Duration Limit
      const elapsed = Date.now() - startTime;
      if (elapsed >= this.maxDurationMs) {
        await appendAuditLog({
          command: 'action_loop',
          source: 'action_loop',
          decision: 'BLOCKED',
          details: `Loop timeout exceeded (${elapsed}ms >= ${this.maxDurationMs}ms)`
        });
        return {
          status: 'TIMEOUT',
          executedSteps: stepCount,
          results,
          error: `Loop exceeded max duration of ${Math.round(this.maxDurationMs / 1000)}s`
        };
      }

      // 3. Check Step Limit
      if (stepCount >= this.maxSteps) {
        await appendAuditLog({
          command: 'action_loop',
          source: 'action_loop',
          decision: 'BLOCKED',
          details: `Step count limit reached (${stepCount} >= ${this.maxSteps})`
        });
        return {
          status: 'MAX_STEPS_REACHED',
          executedSteps: stepCount,
          results
        };
      }

      // 4. Check Operator Armed Status for Dangerous Actions
      const isDangerous = DANGEROUS_ACTION_COMMANDS.has(step.action);
      if (isDangerous && !isOperatorArmed(state)) {
        await appendAuditLog({
          command: step.action,
          source: 'action_loop',
          decision: 'DENIED',
          details: 'Action loop encountered dangerous action while operator is disarmed'
        });
        return {
          status: 'DISARMED_HALT',
          executedSteps: stepCount,
          results,
          error: `Operator is disarmed. Cannot execute action '${step.action}'`
        };
      }

      // 5. Dry-Run Mode
      if (this.dryRun) {
        const simResult = {
          step: stepCount + 1,
          action: step.action,
          target: step.target,
          reasoning: step.reasoning,
          simulated: true,
          status: 'DRY_RUN'
        };
        results.push(simResult);
        await appendAuditLog({
          command: step.action,
          source: 'action_loop_dry_run',
          decision: 'ALLOWED',
          details: `[SIMULATED] Would execute '${step.action}' on ${JSON.stringify(step.target)}`
        });
        if (onStepUpdate) onStepUpdate(simResult);
        stepCount++;
        continue;
      }

      // 6. Step-by-Step Approval Mode
      if (this.stepApproval && isDangerous) {
        if (this.requestApproval) {
          const approved = await this.requestApproval(step.action, step.target);
          if (!approved) {
            await appendAuditLog({
              command: step.action,
              source: 'action_loop',
              decision: 'DENIED',
              details: 'Step rejected by operator during step-by-step approval'
            });
            return {
              status: 'REJECTED_BY_OPERATOR',
              executedSteps: stepCount,
              results,
              error: `Action '${step.action}' was rejected by operator`
            };
          }
        }
      }

      // 7. Execute Action
      try {
        let stepResult = null;
        if (this.executor) {
          stepResult = await this.executor(step.action, step.target, tabId);
        }

        const recorded = {
          step: stepCount + 1,
          action: step.action,
          target: step.target,
          reasoning: step.reasoning,
          result: stepResult,
          status: 'SUCCESS'
        };

        results.push(recorded);
        await appendAuditLog({
          command: step.action,
          source: 'action_loop',
          decision: 'ALLOWED',
          details: `Executed step ${stepCount + 1}: ${step.action}`
        });

        if (onStepUpdate) onStepUpdate(recorded);
        stepCount++;
      } catch (err) {
        await appendAuditLog({
          command: step.action,
          source: 'action_loop',
          decision: 'ERROR',
          details: `Execution error on step ${stepCount + 1}: ${err.message}`
        });
        return {
          status: 'ERROR',
          executedSteps: stepCount,
          results,
          error: err.message
        };
      }
    }

    return {
      status: 'COMPLETED',
      executedSteps: stepCount,
      results
    };
  }
}
