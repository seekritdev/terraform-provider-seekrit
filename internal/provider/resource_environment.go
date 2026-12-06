package provider

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/seekritdev/terraform-provider-seekrit/internal/mlkemgrant"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/seekritdev/terraform-provider-seekrit/internal/client"
	"github.com/seekritdev/terraform-provider-seekrit/internal/crypto"
)

var (
	_ resource.Resource                   = &environmentResource{}
	_ resource.ResourceWithConfigure      = &environmentResource{}
	_ resource.ResourceWithImportState    = &environmentResource{}
	_ resource.ResourceWithValidateConfig = &environmentResource{}
)

// NewEnvironmentResource is the seekrit_environment resource factory.
func NewEnvironmentResource() resource.Resource { return &environmentResource{} }

type environmentResource struct{ data *providerData }

type environmentModel struct {
	ID            types.String `tfsdk:"id"`
	ApplicationID types.String `tfsdk:"application_id"`
	GroupID       types.String `tfsdk:"group_id"`
	Name          types.String `tfsdk:"name"`
	Slug          types.String `tfsdk:"slug"`
	Legacy        types.Bool   `tfsdk:"legacy"`
	CreatedAt     types.String `tfsdk:"created_at"`
	UpdatedAt     types.String `tfsdk:"updated_at"`
}

func environmentToModel(e *client.Environment, legacy types.Bool) environmentModel {
	return environmentModel{
		ID:            types.StringValue(e.ID),
		Legacy:        legacy,
		ApplicationID: stringOrNull(e.ApplicationID),
		GroupID:       stringOrNull(e.GroupID),
		Name:          types.StringValue(e.Name),
		Slug:          types.StringValue(e.Slug),
		CreatedAt:     types.StringValue(e.CreatedAt),
		UpdatedAt:     types.StringValue(e.UpdatedAt),
	}
}

func (r *environmentResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_environment"
}

func (r *environmentResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A seekrit environment, owned by exactly one of an application or a group. " +
			"New environments use ML-KEM-1024. The provider wraps the data key locally for its service token, inherited app readers and the workspace recovery quorum.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Server-generated environment id (`env_…`).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"application_id": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "The owning application id. Exactly one of `application_id` or " +
					"`group_id` must be set. Immutable — changing ownership replaces the environment.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"group_id": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "The owning group id. Exactly one of `application_id` or " +
					"`group_id` must be set. Immutable — changing ownership replaces the environment.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"legacy": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "Use P-256 when creating this environment for older clients or an existing P-256 recovery policy. This creation preference does not replace or rekey existing environments.",
			},
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Human-readable environment name (editable in place).",
			},
			"slug": schema.StringAttribute{
				Required: true,
				MarkdownDescription: "URL-safe identifier, unique per owner and the key group " +
					"composition matches on. Immutable — changing it replaces the environment.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Creation timestamp (ISO 8601).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"updated_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Last-update timestamp (ISO 8601).",
			},
		},
	}
}

func (r *environmentResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg environmentModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// A value referencing another resource's computed id is Unknown (not Null)
	// at plan time — that still counts as "set", so validate on null-ness only.
	appSet := !cfg.ApplicationID.IsNull()
	grpSet := !cfg.GroupID.IsNull()
	if appSet == grpSet {
		resp.Diagnostics.AddError(
			"Invalid environment owner",
			"Exactly one of `application_id` or `group_id` must be set.",
		)
	}
}

func (r *environmentResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = configureResource(req, resp)
}

func (r *environmentResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan environmentModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	kind, id := "apps", plan.ApplicationID.ValueString()
	if !plan.GroupID.IsNull() {
		kind, id = "groups", plan.GroupID.ValueString()
	}
	env, err := r.data.createEnvironment(ctx, kind, id, plan.Name.ValueString(), plan.Slug.ValueString(), plan.Legacy.ValueBool())
	if err != nil {
		resp.Diagnostics.AddError("Error creating environment", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, environmentToModel(env, plan.Legacy))...)
}

// Bind a fresh DEK to its final environment, recipients and recovery policy before posting it.
func (d *providerData) createEnvironment(ctx context.Context, kind, id, name, slug string, legacy bool) (*client.Environment, error) {
	dek, err := crypto.GenerateDEK()
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	envID, err := crypto.RandomID("env", 24)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"name": name, "slug": slug}
	if legacy {
		keys, err := d.client.RecoveryCreationKeys(ctx, d.orgID)
		if err != nil {
			return nil, err
		}
		wrapped, err := crypto.WrapDEK(dek, d.tokenPubJWK)
		if err != nil {
			return nil, err
		}
		users, err := d.wrapAppRecipients(ctx, kind, id, dek)
		if err != nil {
			return nil, err
		}
		body["environmentId"] = envID
		body["wrappedDek"] = wrapped
		body["userGrants"] = users
		body["expectedRecoveryPublicKey"] = keys.LegacyKey
		if keys.LegacyKey != nil {
			recovery, err := crypto.WrapDEK(dek, *keys.LegacyKey)
			if err != nil {
				return nil, err
			}
			body["recoveryWrappedDek"] = recovery
		}
		if keys.Policy != nil {
			cover, err := crypto.PrepareQuorumCover(d.orgID, envID, "legacy", *keys.Policy, dek)
			if err != nil {
				return nil, err
			}
			body["recovery"] = cover
		}
	} else {
		if d.recipient == nil {
			return nil, fmt.Errorf("upgrade the provider's SEEKRIT_TOKEN to create an ML-KEM-1024 environment, or choose legacy = true")
		}
		plan, err := d.client.EnvironmentCreationPlan(ctx, d.orgID, kind, id)
		if err != nil {
			return nil, err
		}
		if len(plan.Blockers) > 0 {
			return nil, fmt.Errorf("%s Upgrade these keys or explicitly set legacy = true", strings.Join(plan.Blockers, " "))
		}
		generation, err := uuid.NewRandom()
		if err != nil {
			return nil, err
		}
		initial := client.InitialGeneration{EnvironmentID: envID, Generation: generation.String()}
		ownKey := "mlkem1024." + base64.RawURLEncoding.EncodeToString(d.recipient.PublicKey().Bytes())
		ownGrant := false
		for _, recipient := range plan.Recipients {
			if recipient.Type == "service_token" && recipient.ID == d.tokenID {
				if recipient.PublicKey != ownKey {
					return nil, fmt.Errorf("the registered key does not match the provider's SEEKRIT_TOKEN")
				}
				ownGrant = true
			}
			wrapped, err := mlkemgrant.Seal(dek, d.orgID, envID, initial.Generation, recipient.Principal, recipient.PublicKey)
			if err != nil {
				return nil, fmt.Errorf("wrap environment key for %s: %w", recipient.Label, err)
			}
			initial.Grants = append(initial.Grants, client.InitialGrant{Principal: recipient.Principal, PublicKey: recipient.PublicKey, WrappedDEK: wrapped})
		}
		if !ownGrant {
			return nil, fmt.Errorf("missing the provider service token in the creation plan")
		}
		if plan.Recovery != nil {
			initial.Recovery, err = crypto.PrepareQuorumCover(d.orgID, envID, initial.Generation, *plan.Recovery, dek)
			if err != nil {
				return nil, err
			}
		}
		body["initialGeneration"] = initial
	}
	return d.client.CreateEnvironment(ctx, d.orgID, kind, id, body)
}

func (r *environmentResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state environmentModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	env, err := r.data.client.GetEnvironment(ctx, r.data.orgID, state.ID.ValueString())
	if err != nil {
		if client.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Error reading environment", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, environmentToModel(env, state.Legacy))...)
}

func (r *environmentResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan environmentModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	env, err := r.data.client.UpdateEnvironment(ctx, r.data.orgID, plan.ID.ValueString(), plan.Name.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Error updating environment", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, environmentToModel(env, plan.Legacy))...)
}

func (r *environmentResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state environmentModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.data.client.DeleteEnvironment(ctx, r.data.orgID, state.ID.ValueString()); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Error deleting environment", err.Error())
	}
}

func (r *environmentResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
