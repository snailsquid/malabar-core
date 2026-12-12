export default {
  commands: {
    greet(ctx, args) {
      const greeting = ctx.config.get("greeting") || "Hello";
      const excited = Boolean(ctx.config.get("excited"));
      const target = args && args.trim().length > 0
        ? args.trim()
        : (ctx.sender ? ctx.sender.name : "friend");
      const tail = excited ? "!! 🎉" : ".";
      ctx.reply(`${greeting}, ${target}${tail}`);
    },

    badge(ctx) {
      const token = ctx.config.get("vip_token");
      if (token && String(token).length > 0) {
        ctx.reply(`🪪 VIP badge active for this room (secret length: ${String(token).length} chars, hidden).`);
      } else {
        ctx.reply(`No VIP token configured yet. A Room Admin can run \`${ctx.prefix}config greeter vip_token\` to set it via DM.`);
      }
    },
  },

  onMemberJoin(ctx, event) {
    const greeting = ctx.config.get("greeting") || "Hello";
    const excited = Boolean(ctx.config.get("excited"));
    const who = event.displayName || event.userId || "new member";
    const tail = excited ? "!! Welcome aboard! 🎉" : ". Welcome to the room!";
    ctx.reply(`👋 ${greeting}, ${who}${tail}`);
  },
};
