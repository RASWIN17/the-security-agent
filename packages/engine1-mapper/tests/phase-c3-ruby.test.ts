import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { compileCodebaseMap, createCodeParser } from "../src/index.js";

const tempDirs: string[] = [];
const sharedParser = createCodeParser();

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeFiles(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

afterAll(() => {
  sharedParser.dispose();
});

describe("Phase C3: Ruby / Rails Inheritance, Concerns, Ordered Callbacks, if:/unless: & Pundit", () => {
  it("resolves Zeitwerk inheritance, included concerns, complementary if/unless guards, skip_before_action, prepend_before_action, and Pundit action-isolation vs class-level hooks", async () => {
    const ws = makeTempDir("phase-c3-rails-");
    writeFiles(ws, {
      Gemfile: `source "https://rubygems.org"\ngem "rails", "~> 7.2"\n`,
      "app/controllers/concerns/api_token_guard.rb": `
module ApiTokenGuard
  extend ActiveSupport::Concern

  included do
    before_action :load_trace_id
  end

  def bearer_request?
    request.authorization.to_s.start_with?('Bearer ')
  end

  def authenticate_api_token!
    token = request.headers['X-Api-Token']
    render json: { error: 'unauthorized' }, status: :unauthorized if token.blank?
  end

  def load_trace_id
    Current.trace_id = request.request_id
  end
end
`,
      "app/controllers/application_controller.rb": `
class ApplicationController < ActionController::Base
  before_action :authenticate_user!, unless: :devise_controller?
end
`,
      "app/controllers/api/base_controller.rb": `
class Api::BaseController < ApplicationController
  include ApiTokenGuard
  skip_before_action :authenticate_user!
  before_action :authenticate_api_token!, if: :bearer_request?
  before_action :authenticate_user!, unless: :bearer_request?
end
`,
      "app/controllers/api/v1/ledgers_controller.rb": `
class Api::V1::LedgersController < Api::BaseController
  skip_before_action :authenticate_api_token!, :authenticate_user!, only: [:health]
  def index; end
  def health; end
  def publish; end
end
`,
      "app/controllers/policies_controller.rb": `
class PoliciesController < ActionController::API
  def index; end
  def update
    authorize(@policy)
  end
end
`,
      "app/controllers/verified_policies_controller.rb": `
class VerifiedPoliciesController < ActionController::API
  after_action :verify_authorized, except: [:ping]
  def show; end
  def ping; end
end
`,
      "app/controllers/conditional_controller.rb": `
class ConditionalController < ActionController::API
  before_action :authenticate_user!, if: :feature_flag_enabled?
  def run; end
end
`,
      "app/controllers/lambda_controller.rb": `
class LambdaController < ActionController::API
  before_action -> { redirect_to '/login' unless session[:uid] }
  def dashboard; end
end
`,
      "app/controllers/missing_concern_controller.rb": `
class MissingConcernController < ActionController::API
  include ThirdParty::UnknownAuthConcern
  def item; end
end
`,
      "config/routes.rb": `
Rails.application.routes.draw do
  draw(:extra)
  namespace :api do
    namespace :v1 do
      resources :ledgers, only: [:index], param: :ledger_slug do
        collection do
          get :health
        end
        post :publish, on: :member
      end
    end
  end
  resources :policies, only: [:index, :update]
  get '/verified' => 'verified_policies#show'
  get '/verified/ping', to: 'verified_policies#ping'
  get '/conditional/run', to: 'conditional#run'
  get '/lambda/dash', to: 'lambda#dashboard'
  get '/missing/item', to: 'missing_concern#item'
end
`,
      "config/routes/extra.rb": `
get '/extra-health', to: 'api/v1/ledgers#health'
`,
    });

    const run1 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const run2 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    expect(run1.map.structural_hash).toBe(run2.map.structural_hash);

    const byKey = (method: string, routePath: string) =>
      run1.map.entry_points.find((e) => e.method === method && e.path === routePath);

    // Paired `if: :bearer_request?` + `unless: :bearer_request?` protects 100% of paths -> resolved
    const ledgerIndex = byKey("GET", "/api/v1/ledgers");
    expect(ledgerIndex?.guard_status).toBe("resolved");
    expect(ledgerIndex?.guards).toEqual(
      expect.arrayContaining(["authenticate_api_token!", "authenticate_user!"]),
    );

    const ledgerPublish = byKey("POST", "/api/v1/ledgers/{ledger_slug}/publish");
    expect(ledgerPublish?.guard_status).toBe("resolved");

    // `skip_before_action` only: [:health] leaves `health` and `/extra-health` (via draw(:extra)) verified_none!
    expect(byKey("GET", "/api/v1/ledgers/health")?.guard_status).toBe("verified_none");
    expect(byKey("GET", "/extra-health")?.guard_status).toBe("verified_none");

    // Pundit isolation: action-body `authorize(@policy)` applies ONLY to `update`, NEVER to `index`
    expect(byKey("PATCH", "/policies/{id}")?.guard_status).toBe("resolved");
    expect(byKey("PATCH", "/policies/{id}")?.guards).toContain("authorize");
    expect(byKey("GET", "/policies")?.guard_status).toBe("verified_none");
    expect(byKey("GET", "/policies")?.guards).toEqual([]);

    // Pundit class hook: `after_action :verify_authorized, except: [:ping]` protects `show` but NOT `ping`
    expect(byKey("GET", "/verified")?.guard_status).toBe("resolved");
    expect(byKey("GET", "/verified")?.guards).toContain("verify_authorized");
    expect(byKey("GET", "/verified/ping")?.guard_status).toBe("verified_none");

    // Uncomplemented conditional `if:` / lambda / unresolved concern -> fail-closed unresolved_dynamic
    expect(byKey("GET", "/conditional/run")?.guard_status).toBe("unresolved_dynamic");
    expect(byKey("GET", "/conditional/run")?.guard_unresolved_reason).toBe(
      "dynamic_wrapper_or_middleware",
    );
    expect(byKey("GET", "/lambda/dash")?.guard_status).toBe("unresolved_dynamic");
    expect(byKey("GET", "/lambda/dash")?.guard_unresolved_reason).toBe(
      "dynamic_wrapper_or_middleware",
    );
    expect(byKey("GET", "/missing/item")?.guard_status).toBe("unresolved_dynamic");
    expect(byKey("GET", "/missing/item")?.guard_unresolved_reason).toBe(
      "unresolved_superclass_or_concern",
    );
  });
});
