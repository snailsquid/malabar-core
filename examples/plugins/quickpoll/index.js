function renderResults(poll, closed) {
  const counts = poll.options.map(() => 0);
  const voters = Object.values(poll.votes || {});
  for (const idx of voters) {
    if (idx >= 0 && idx < counts.length) {
      counts[idx] += 1;
    }
  }
  const total = voters.length;
  const header = closed
    ? `🏁 Poll closed: ${poll.question} (${total} vote${total === 1 ? "" : "s"})`
    : `📊 Active poll: ${poll.question} (${total} vote${total === 1 ? "" : "s"})`;

  const lines = [header];
  for (let i = 0; i < poll.options.length; i++) {
    const c = counts[i];
    const pct = total > 0 ? Math.round((c / total) * 100) : 0;
    lines.push(`  ${i + 1}. ${poll.options[i]} — ${c} (${pct}%)`);
  }
  return lines.join("\n");
}

function closePollNow(ctx, pollId) {
  const key = "poll:" + pollId;
  const poll = ctx.store.get(key);
  if (!poll || poll.closed) {
    return false;
  }
  poll.closed = true;
  ctx.store.set(key, poll, 86400);
  if (ctx.store.get("active_poll_id") === pollId) {
    ctx.store.delete("active_poll_id");
  }
  if (poll.jobId) {
    ctx.schedule.cancel(poll.jobId);
  }
  ctx.reply(renderResults(poll, true));
  return true;
}

export default {
  commands: {
    poll(ctx, args) {
      const trimmed = (args || "").trim();
      if (!trimmed.includes("|")) {
        ctx.reply(
          `Usage: \`${ctx.prefix}poll [seconds] <question> | <option 1> | <option 2>\`\nExample: \`${ctx.prefix}poll 30 Lunch? | Ramen | Tacos | Sushi\``
        );
        return;
      }

      const rawDefault = Number(ctx.config.get("default_duration_secs"));
      const defaultSecs =
        Number.isFinite(rawDefault) && rawDefault >= 1
          ? Math.min(86400, Math.floor(rawDefault))
          : 60;
      let durationSecs = defaultSecs;
      let rest = trimmed;

      const firstSpace = trimmed.indexOf(" ");
      if (firstSpace > 0) {
        const maybeNum = Number(trimmed.slice(0, firstSpace));
        if (Number.isInteger(maybeNum) && maybeNum >= 1 && maybeNum <= 86400) {
          durationSecs = maybeNum;
          rest = trimmed.slice(firstSpace + 1).trim();
        }
      }

      const parts = rest.split("|").map((s) => s.trim()).filter((s) => s.length > 0);
      if (parts.length < 3) {
        ctx.reply("Please provide a question and at least 2 options separated by `|`.");
        return;
      }

      const question = parts[0];
      const options = parts.slice(1, 11);
      const pollId =
        "poll-" + Date.now() + "-" + Math.random().toString(36).slice(2, 8);

      const promptLines = [
        `📊 Poll: ${question}`,
        ...options.map((opt, idx) => `  ${idx + 1}. ${opt}`),
        `Quote-reply to this message with a number (1–${options.length}) to vote! Closes in ${durationSecs}s.`,
      ];

      ctx.replyAndBind(promptLines.join("\n"), {
        sessionId: pollId,
        singleUse: false,
        ttlSeconds: durationSecs + 60,
      });

      const jobId = ctx.schedule.after(durationSecs, "close_poll", { pollId });

      ctx.store.set(
        "poll:" + pollId,
        {
          id: pollId,
          question,
          options,
          votes: {},
          closed: false,
          jobId,
          createdBy: ctx.sender ? ctx.sender.name : "system",
        },
        durationSecs + 86400
      );
      ctx.store.set("active_poll_id", pollId, durationSecs + 300);
    },

    polls(ctx) {
      const activeId = ctx.store.get("active_poll_id");
      if (!activeId) {
        ctx.reply(`No active poll right now. Start one with \`${ctx.prefix}poll <question> | <opt1> | <opt2>\`.`);
        return;
      }
      const poll = ctx.store.get("poll:" + activeId);
      if (!poll || poll.closed) {
        ctx.reply("No active poll right now.");
        return;
      }
      ctx.reply(renderResults(poll, false));
    },

    closepoll(ctx) {
      const activeId = ctx.store.get("active_poll_id");
      if (!activeId || !closePollNow(ctx, activeId)) {
        ctx.reply("No active poll to close.");
      }
    },
  },

  onReply(ctx, session, message) {
    const key = "poll:" + session.id;
    const poll = ctx.store.get(key);
    if (!poll || poll.closed) {
      ctx.reply("This poll is already closed.");
      return;
    }

    const raw = (message.text || "").trim();
    let choiceIdx = -1;
    const num = Number(raw);
    if (Number.isInteger(num) && num >= 1 && num <= poll.options.length) {
      choiceIdx = num - 1;
    } else {
      const lower = raw.toLowerCase();
      choiceIdx = poll.options.findIndex((o) => o.toLowerCase() === lower);
    }

    if (choiceIdx < 0) {
      ctx.reply(`Please reply with a number between 1 and ${poll.options.length} (or an option name).`);
      return;
    }

    const voterId = ctx.sender ? ctx.sender.id : "unknown";
    const voterName = ctx.sender ? ctx.sender.name : "Someone";
    const changed = Object.prototype.hasOwnProperty.call(poll.votes, voterId);
    poll.votes[voterId] = choiceIdx;
    ctx.store.set(key, poll, 86400);

    const verb = changed ? "Updated vote" : "Recorded vote";
    ctx.reply(`🗳️ ${verb} for "${poll.options[choiceIdx]}" from ${voterName}.`);
  },

  onSchedule(ctx, job) {
    if (job.name === "close_poll" && job.payload && job.payload.pollId) {
      closePollNow(ctx, job.payload.pollId);
    }
  },
};
