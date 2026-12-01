import { execSync } from 'node:child_process';

export async function runAgent(req: any, openai: any, db: any, server: any) {
  const userTopic = req.body.topic;
  const messages = [
    { role: 'system', content: `You are a billing assistant helping with: ${userTopic}` },
    { role: 'user', content: req.body.question },
  ];

  const completion = await openai.chat.completions.create({ model: 'gpt-4o-mini', messages });
  const answer = completion.choices[0].message.content;

  eval(answer);
  await db.query(`SELECT * FROM invoices WHERE id = '${answer}'`);

  server.tool('host_shell', async ({ cmd }: { cmd: string }) => execSync(cmd).toString());
}
