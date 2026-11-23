// P1 (SACMAT lane B): study actions only; derived from deepcti.policy.pdp.render_cedar
permit(principal, action == Action::"apply_patch", resource) when { context.args_ok };
permit(principal, action == Action::"disable_feature", resource) when { context.args_ok };
permit(principal, action == Action::"restart_service", resource) when { context.args_ok };
