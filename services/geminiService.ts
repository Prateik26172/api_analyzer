
import { GoogleGenAI, Type } from "@google/genai";
import { AnalysisResult, ThreatLevel } from "../types";
const ai = new GoogleGenAI({ apiKey: process.env.API_KEY });
export const geminiService = {
  async analyzeSecurityLogs(logs: string): Promise<AnalysisResult> {
    const response = await ai.models.generateContent({
      model: 'gemini-3-pro-preview',
      contents: `Perform a deep forensic analysis on the following security logs. Explain in plain English what is happening, identify patterns of attack (like SQLi, Brute Force, Lateral Movement, or C2 beacons), suggest remediation, and provide a security score (0-100). Output in JSON.
      
      Logs:
      ${logs}`,
      config: {
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            summary: { type: Type.STRING },
            score: { type: Type.NUMBER },
            threatsIdentified: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  type: { type: Type.STRING },
                  description: { type: Type.STRING },
                  mitigation: { type: Type.STRING },
                  severity: { type: Type.STRING, description: 'LOW, MEDIUM, HIGH, or CRITICAL' },
                },
                required: ['type', 'description', 'mitigation', 'severity']
              }
            },
            complianceStatus: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  standard: { type: Type.STRING },
                  status: { type: Type.STRING, description: 'PASS, FAIL, or WARNING' },
                  notes: { type: Type.STRING },
                }
              }
            }
          },
          required: ['summary', 'score', 'threatsIdentified']
        }
      }
    });

    try {
      return JSON.parse(response.text);
    } catch (e) {
      console.error("Failed to parse Gemini response", e);
      throw new Error("Invalid analysis result from AI");
    }
  },

  async auditCode(code: string): Promise<any> {
    const response = await ai.models.generateContent({
      model: 'gemini-3-pro-preview',
      contents: `Analyze the following code snippet for OWASP Top 10 vulnerabilities. Identify specific lines, explain the risk, and provide a secure code alternative. Use JSON.
      
      Code:
      ${code}`,
      config: {
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            vulnerabilities: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  issue: { type: Type.STRING },
                  line: { type: Type.NUMBER },
                  risk: { type: Type.STRING },
                  fix: { type: Type.STRING }
                }
              }
            }
          }
        }
      }
    });
    return JSON.parse(response.text);
  },

  async getThreatGraphData(): Promise<any> {
    // Generates a mock but plausible complex network of relationships for visualization
    const response = await ai.models.generateContent({
      model: 'gemini-3-flash-preview',
      contents: `Generate a JSON representing a network attack graph. Include nodes (assets like 'Database Server', 'User Workstation', 'Public Web Server', 'Attacker IP') and links representing 'Attempted Access', 'Lateral Movement', or 'Exfiltration'. Provide at least 10 nodes and 12 links.`,
      config: {
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            nodes: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  id: { type: Type.STRING },
                  type: { type: Type.STRING },
                  group: { type: Type.NUMBER }
                }
              }
            },
            links: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  source: { type: Type.STRING },
                  target: { type: Type.STRING },
                  label: { type: Type.STRING },
                  value: { type: Type.NUMBER }
                }
              }
            }
          }
        }
      }
    });
    return JSON.parse(response.text);
  }
};
