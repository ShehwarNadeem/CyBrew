// Only the small, re-encoded thumbnail leaves the browser.
async function thumbnail(file) {
  if (!["image/jpeg", "image/png", "image/webp"].includes(file.type) ||
      file.size > 5 * 1024 * 1024)
    throw Error("Choose a PNG, JPEG or WebP up to 5 MiB.");
  let image;
  try {
    image = await createImageBitmap(file);
  } catch {
    throw Error("This photo could not be opened.");
  }
  try {
    const {width, height} = image;
    const side = Math.min(width, height);
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = 192;
    const ctx = canvas.getContext("2d");
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(image, (width-side)/2, (height-side)/2, side, side, 0, 0, 192, 192);
    return canvas.toDataURL("image/png");
  } finally {
    image.close();
  }
}

export function accountUI({$, api, dialog, modal, esc, ic, btn, toast, fail, resetSession, state}) {
  modal.addEventListener("close", () => {
    if (!modal.open && modal.querySelector("#profileForm, #recoveryCode"))
      modal.replaceChildren();
  });
  const presets = Array.from({length:8}, (_,i) => `avatar${i+1}.svg`);
  const avatar = (src, name) => src
    ? `<img src="${esc(src)}" alt="">`
    : esc(Array.from(name || "G").slice(0,2).join("").toUpperCase());
  function header() {
    const {profile, username} = state();
    const name = profile.name || username || "Guest";
    return `<span class="local"><i></i><span>${esc(name)}</span></span>
      <button class="icon-btn account" data-act="account" title="Account settings" aria-label="Account settings for ${esc(name)}">${avatar(profile.avatar,name)}</button>`;
  }
  function open() {
    const {profile:p, username} = state();
    if (!username) return dialog("Guest session",
      `<p>Download reports before leaving. Ending this session deletes guest work.</p>
      ${btn("Reports","file-text","nav","","reports")} ${btn("End guest session","x","logout","primary")}`);
    const field = (label, name, limit, type="text") =>
      `<label>${label}<input type="${type}" name="${name}" maxlength="${limit}" value="${esc(p[name])}"></label>`;
    const current = `<label>Current password<input type="password" required name="current" autocomplete="current-password"></label>`;
    dialog("Account settings", `<div class="profileTabs">
      <button data-act="accountTab" data-val="profile" aria-pressed="true">${ic("circle-dot",16)}Profile</button>
      <button data-act="accountTab" data-val="security" aria-pressed="false">${ic("key-round",16)}Security</button>
    </div>
    <form id="profileForm">
      <div class="identity">
        <span id="portrait">${avatar(p.avatar,p.name || username)}</span>
        <div><strong>${esc(p.name || username)}</strong><small>@${esc(username)} · Local account</small>
        <div class="photoTools"><button class="link" type="button" id="uploadPhoto">${ic("upload",15)}Upload photo</button>
        <button class="link" type="button" id="clearPhoto">Use initials</button></div></div>
      </div>
      <input type="file" id="photoFile" accept="image/png,image/jpeg,image/webp" hidden>
      <div class="portraits">${presets.map((src,i) => `<button type="button" aria-label="Avatar ${i+1}" aria-pressed="${src===p.avatar}" data-image="${src}">${avatar(src)}</button>`).join("")}</div>
      <small>Choose an avatar or upload a PNG, JPEG or WebP up to 5 MiB.</small>
      <div class="profileFields">${field("Display name","name",80)}${field("Email","email",254,"email")}
        ${field("Role","role",80)}${field("Organization","organization",100)}</div>
      <p>These details stay on this computer. Sign in with your username.</p>
      <div class="formfoot"><button class="btn primary">Save profile</button></div>
    </form>
    <section id="securityPanel" hidden>
      <form id="changePassword"><h3>Change password</h3>${current}
        <label>New password<input type="password" required minlength="8" name="password" autocomplete="new-password" placeholder="At least 8 characters"></label>
        <label>Confirm new password<input type="password" required name="confirm" autocomplete="new-password"></label>
        <p>Changing your password signs out all browser sessions and clears your recovery code.</p>
        <button class="btn primary">Change password</button>
      </form>
      <form id="makeCode"><h3>Offline recovery</h3>
        <p>${p.hasCode ? "A recovery code is active. Generating another replaces it." : "Generate a one-time code before you forget your password."} Save it somewhere private. CyBrew does not send reset emails.</p>
        ${current}<button class="btn">${p.hasCode ? "Replace" : "Generate"} recovery code</button>
      </form>
    </section>
    <div class="accountFooter">${btn("Reports","file-text","nav","","reports")}${btn("Sign out","arrow-right","logout")}</div>`, true);
    const form = $("#profileForm");
    const input = $("#photoFile");
    form.photo = p.avatar || "";
    form.elements.name.addEventListener("input", () => {
      const name = form.elements.name.value.trim() || username;
      $(".identity strong").textContent = name;
      if (!form.photo) $("#portrait").innerHTML = avatar("",name);
    });
    function choose(src) {
      form.photo = src;
      $("#portrait").innerHTML = avatar(src,form.elements.name.value.trim() || username);
      for (const b of form.querySelectorAll("[data-image]"))
        b.setAttribute("aria-pressed", b.dataset.image === src);
      $("#error",modal).textContent = "";
    }
    for (const b of form.querySelectorAll("[data-image]"))
      b.onclick = () => choose(b.dataset.image);
    $("#clearPhoto").onclick = () => choose("");
    $("#uploadPhoto").onclick = () => input.click();
    input.onchange = async () => {
      const file = input.files[0];
      if (!file) return;
      input.value = "";
      form.inert = true;
      try {
        const src = await thumbnail(file);
        if (form.isConnected) choose(src);
      } catch (error) {
        if (form.isConnected) fail(error);
      } finally {
        form.inert = false;
      }
    };
  }
  function tab(name) {
    $("#profileForm").hidden = name !== "profile";
    $("#securityPanel").hidden = name !== "security";
    for (const b of modal.querySelectorAll("[data-act=accountTab]"))
      b.setAttribute("aria-pressed",b.dataset.val === name);
    $("#error",modal).textContent = "";
  }
  const forms = {
    async profileForm(values, form) {
      const profile = await api("profile",{...values, avatar: form.photo});
      state().profile = profile;
      const button = $(".account");
      button.previousElementSibling.remove();
      button.outerHTML = header();
      if (form.isConnected) modal.close();
      toast("Profile saved");
    },
    async changePassword({current,password,confirm}) {
      if (password !== confirm) throw Error("Passwords do not match.");
      await api("password",{current,password});
      sessionStorage.setItem("passwordChanged","yes");
      resetSession();
    },
    async makeCode({current}) {
      const {code} = await api("recovery",{current});
      state().profile.hasCode = true;
      dialog("Save your recovery code",`<p>This code works once for <strong>${esc(state().username)}</strong>. Keep it separate from your password. You cannot view it again after closing this window.</p>
        <input id="recoveryCode" readonly aria-label="Recovery code" value="${esc(code)}">
        <div class="formfoot">${btn("Copy code","copy","copyRecovery")}${btn("Done","check","close","primary")}</div>`);
    }
  };
  async function copy() {
    const input = $("#recoveryCode");
    input.select();
    try {
      await navigator.clipboard.writeText(input.value);
      toast("Recovery code copied");
    } catch {
      throw Error("Copy the selected code manually.");
    }
  }
  return {header,open,tab,forms,copy};
}
