import {
  classifyServiceIntake,
  containsSensitiveMaterial,
  createApprovalGate,
  decideApprovalGate,
  draftPostmortemEvidence,
  evaluateCicdSecurityRun,
  renderIssuePanel,
  routeServiceIntake,
  scoreSecurityFinding,
  triageSecurityFinding,
} from "../src/index.js";
import * as panelModel from "../static/issue-panel/src/panel-model.js";

globalThis.AgenticOpsDemo = {
  handlers: {
    classifyServiceIntake,
    containsSensitiveMaterial,
    createApprovalGate,
    decideApprovalGate,
    draftPostmortemEvidence,
    evaluateCicdSecurityRun,
    renderIssuePanel,
    routeServiceIntake,
    scoreSecurityFinding,
    triageSecurityFinding,
  },
  panelModel,
};
