import { type DynamicModule, Module } from '@nestjs/common';
import { APP_FILTER, APP_GUARD, APP_INTERCEPTOR } from '@nestjs/core';
import { AgentEnrollController } from './agent/agent-enroll.controller';
import { AgentService } from './agent/agent.service';
import { AgentGatewayServer } from './agent/gateway.server';
import { AuditController } from './audit/audit.controller';
import { AuditService } from './audit/audit.service';
import { AuthController } from './auth/auth.controller';
import { AuthGuard } from './auth/auth.guard';
import { AuthService } from './auth/auth.service';
import { AuthzService } from './auth/authz.service';
import { BackupController } from './backup/backup.controller';
import { BackupCredentialsService } from './backup/backup-credentials.service';
import { BackupPoliciesService } from './backup/backup-policies.service';
import { BackupReposService } from './backup/backup-repos.service';
import { BackupRunsService } from './backup/backup-runs.service';
import { BackupSchedulerService } from './backup/backup-scheduler.service';
import { RestoresService } from './backup/restores.service';
import { MfaService } from './auth/mfa.service';
import { TokenService } from './auth/token.service';
import { ApplicationsController } from './discovery/applications.controller';
import { ApplicationsService } from './discovery/applications.service';
import { DiscoveryController } from './discovery/discovery.controller';
import { DiscoveryService } from './discovery/discovery.service';
import { NginxRevisionsController } from './nginx/nginx-revisions.controller';
import { NginxRevisionsService } from './nginx/nginx-revisions.service';
import { JobHooks } from './jobs/job-hooks';
import { BuildsService } from './deploy/builds.service';
import { ComposeAppsService } from './deploy/compose-apps.service';
import { ContainerAppsService } from './deploy/container-apps.service';
import { DeployController, IntegrationsController } from './deploy/deploy.controller';
import { DeploymentsService } from './deploy/deployments.service';
import { ManagedRoutingService } from './deploy/managed-routing.service';
import { PreflightService } from './deploy/preflight.service';
import { RegistryClient } from './deploy/registry.client';
import { SecretsService } from './deploy/secrets.service';
import { WebhooksService } from './deploy/webhooks.service';
import { EnvelopeInterceptor } from './common/envelope';
import { AllExceptionsFilter } from './common/exception.filter';
import { PrismaService } from './common/prisma.service';
import { RateLimiter } from './common/rate-limiter';
import { APP_CONFIG, type AppConfig } from './config/config';
import { EnrollmentsController } from './enrollments/enrollments.controller';
import { EnrollmentsService } from './enrollments/enrollments.service';
import { JobNotifier } from './jobs/job-notifier';
import { JobsController } from './jobs/jobs.controller';
import { JobsService } from './jobs/jobs.service';
import { SweeperService } from './jobs/sweeper.service';
import { CaService } from './pki/ca.service';
import { ServerGroupsController } from './servers/groups.controller';
import { ServersController } from './servers/servers.controller';
import { ServersService } from './servers/servers.service';
import { SetupController } from './setup/setup.controller';
import { SetupService } from './setup/setup.service';
import { UsersController } from './users/users.controller';
import { UsersService } from './users/users.service';
import { VersionController } from './version/version.controller';
import { AlertEngineService } from './observability/alert-engine.service';
import { AlertsService } from './observability/alerts.service';
import { LokiClient, PrometheusClient } from './observability/backends';
import { ChannelsService } from './observability/channels.service';
import { LogIngestService } from './observability/log-ingest.service';
import { LogsService } from './observability/logs.service';
import { MetricsService } from './observability/metrics.service';
import { NotifierService } from './observability/notifier.service';
import { ObservabilityController } from './observability/observability.controller';
import { ScrapeService } from './observability/scrape.service';
import { TelemetryService } from './observability/telemetry.service';
import { DiagnosticsService } from './network/diagnostics.service';
import { GatewaysService } from './network/gateways.service';
import { GatewaysController, NetworkController } from './network/network.controller';
import { NetworkService } from './network/network.service';
import { ProviderService } from './network/provider.service';
import { SshCredentialsService } from './ssh/credentials.service';
import { SshEndpointsService } from './ssh/endpoints.service';
import { SshGatewayService } from './ssh/ssh-gateway.service';
import { SshGrantsService } from './ssh/grants.service';
import { SshSessionRegistry } from './ssh/ssh-registry';
import { SshSessionsService } from './ssh/sessions.service';
import { SshController } from './ssh/ssh.controller';
import { FirewallController } from './firewall/firewall.controller';
import { FirewallPlanner } from './firewall/firewall-planner';
import { FirewallService } from './firewall/firewall.service';
import { FirewallRolloutsService } from './firewall/rollouts.service';
import { FirewallRolloutWorker } from './firewall/rollout-worker';
import { PluginCatalogService } from './plugins/catalog.service';
import { DatabasesService } from './plugins/databases.service';
import { PluginPlansService } from './plugins/plans.service';
import { PluginsController } from './plugins/plugins.controller';
import { PluginsService } from './plugins/plugins.service';
import { RuntimesService } from './plugins/runtimes.service';
import { ApprovalRequestsStore } from './approvals/approval-requests.store';
import { ApprovalsController } from './approvals/approvals.controller';
import { ApprovalsService } from './approvals/approvals.service';
import { McpClientsService } from './mcp/mcp-clients.service';
import { McpDeployService } from './mcp/mcp-deploy.service';
import { McpIdempotencyService } from './mcp/mcp-idempotency.service';
import { McpInvocationsService } from './mcp/mcp-invocations.service';
import { McpKeysService } from './mcp/mcp-keys.service';
import { McpPoliciesService } from './mcp/mcp-policies.service';
import { McpRightsService } from './mcp/mcp-rights.service';
import { McpTimelineService } from './mcp/mcp-timeline.service';
import { McpController } from './mcp/mcp.controller';
import { OAuthController } from './mcp/oauth.controller';
import { OAuthService } from './mcp/oauth.service';

/** Center API modular monolith. Config is injected so tests can boot isolated instances. */
@Module({})
export class AppModule {
  static forRoot(config: AppConfig): DynamicModule {
    return {
      module: AppModule,
      controllers: [
        VersionController,
        SetupController,
        AuthController,
        UsersController,
        AuditController,
        ServersController,
        ServerGroupsController,
        EnrollmentsController,
        JobsController,
        AgentEnrollController,
        DiscoveryController,
        ApplicationsController,
        NginxRevisionsController,
        DeployController,
        IntegrationsController,
        ObservabilityController,
        BackupController,
        NetworkController,
        GatewaysController,
        SshController,
        FirewallController,
        PluginsController,
        // P13
        OAuthController,
        McpController,
        ApprovalsController,
      ],
      providers: [
        { provide: APP_CONFIG, useValue: config },
        PrismaService,
        RateLimiter,
        AuditService,
        TokenService,
        AuthzService,
        MfaService,
        AuthService,
        SetupService,
        UsersService,
        CaService,
        ServersService,
        EnrollmentsService,
        JobNotifier,
        JobHooks,
        JobsService,
        ApplicationsService,
        DiscoveryService,
        NginxRevisionsService,
        SecretsService,
        PreflightService,
        DeploymentsService,
        ContainerAppsService,
        BuildsService,
        ComposeAppsService,
        ManagedRoutingService,
        RegistryClient,
        WebhooksService,
        SweeperService,
        TelemetryService,
        PrometheusClient,
        LokiClient,
        ScrapeService,
        MetricsService,
        LogIngestService,
        LogsService,
        NotifierService,
        ChannelsService,
        AlertEngineService,
        AlertsService,
        BackupCredentialsService,
        BackupReposService,
        BackupRunsService,
        BackupPoliciesService,
        BackupSchedulerService,
        RestoresService,
        // P9 (after NginxRevisionsService: its job hooks must run before the gateway plan sync)
        ProviderService,
        NetworkService,
        DiagnosticsService,
        GatewaysService,
        // P10 SSH gateway
        SshSessionRegistry,
        SshCredentialsService,
        SshEndpointsService,
        SshGrantsService,
        SshSessionsService,
        SshGatewayService,
        // P11 firewall
        FirewallPlanner,
        FirewallService,
        FirewallRolloutWorker,
        FirewallRolloutsService,
        // P12 plugins, runtimes, databases
        PluginCatalogService,
        PluginsService,
        PluginPlansService,
        RuntimesService,
        DatabasesService,
        // P13 MCP / OAuth / approval engine
        McpKeysService,
        McpRightsService,
        McpInvocationsService,
        McpIdempotencyService,
        ApprovalRequestsStore,
        McpPoliciesService,
        OAuthService,
        ApprovalsService,
        McpDeployService,
        McpClientsService,
        McpTimelineService,
        AgentService,
        AgentGatewayServer,
        { provide: APP_GUARD, useClass: AuthGuard },
        { provide: APP_INTERCEPTOR, useClass: EnvelopeInterceptor },
        { provide: APP_FILTER, useClass: AllExceptionsFilter },
      ],
    };
  }
}
