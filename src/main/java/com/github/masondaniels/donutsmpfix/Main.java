package com.github.masondaniels.donutsmpfix;

import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import org.geysermc.mcprotocollib.auth.GameProfile;
import org.geysermc.mcprotocollib.auth.SessionService;
import org.geysermc.mcprotocollib.network.ClientSession;
import org.geysermc.mcprotocollib.network.Session;
import org.geysermc.mcprotocollib.network.event.session.SessionAdapter;
import org.geysermc.mcprotocollib.network.factory.ClientNetworkSessionFactory;
import org.geysermc.mcprotocollib.network.packet.Packet;
import org.geysermc.mcprotocollib.protocol.MinecraftProtocol;
import org.geysermc.mcprotocollib.protocol.data.ProtocolState;
import org.geysermc.mcprotocollib.protocol.packet.common.clientbound.ClientboundDisconnectPacket;
import org.geysermc.mcprotocollib.protocol.packet.common.clientbound.ClientboundKeepAlivePacket;
import org.geysermc.mcprotocollib.protocol.packet.common.clientbound.ClientboundPingPacket;
import org.geysermc.mcprotocollib.protocol.packet.common.serverbound.ServerboundKeepAlivePacket;
import org.geysermc.mcprotocollib.protocol.packet.common.serverbound.ServerboundPongPacket;
import org.geysermc.mcprotocollib.protocol.packet.ingame.clientbound.ClientboundLoginPacket;
import org.geysermc.mcprotocollib.protocol.packet.ingame.clientbound.entity.player.ClientboundPlayerPositionPacket;
import org.geysermc.mcprotocollib.protocol.packet.ingame.clientbound.level.ClientboundChunkBatchFinishedPacket;
import org.geysermc.mcprotocollib.protocol.packet.ingame.serverbound.ServerboundChatCommandPacket;
import org.geysermc.mcprotocollib.protocol.packet.ingame.serverbound.level.ServerboundAcceptTeleportationPacket;
import org.geysermc.mcprotocollib.protocol.packet.ingame.serverbound.level.ServerboundChunkBatchReceivedPacket;
import org.geysermc.mcprotocollib.protocol.packet.ingame.serverbound.level.ServerboundPlayerInputPacket;
import org.geysermc.mcprotocollib.protocol.packet.ingame.serverbound.player.ServerboundMovePlayerPosRotPacket;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import net.raphimc.minecraftauth.MinecraftAuth;
import net.raphimc.minecraftauth.step.java.StepMCProfile;
import net.raphimc.minecraftauth.step.java.session.StepFullJavaSession;
import net.raphimc.minecraftauth.step.msa.StepCredentialsMsaCode;

public class Main {

	private static final Path FILE = Paths.get("accounts.json");
	private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
	private static final List<Account> ACCOUNTS = new ArrayList<>();
	private static final byte[] SALT = "gaming-salt-very-hard-to-crack-asjkdjkaskd".getBytes();

	public static MinecraftClient loginWithCredentials(String email, String password, String hostAndPort) {
		String ip = null;
		int port = 25565;
		try {
			if (!hostAndPort.contains(":")) {
				hostAndPort = hostAndPort + ":25565";
			}

			ip = hostAndPort.split(":")[0];

			port = Integer.parseInt(hostAndPort.split(":")[1]);
		} catch (Exception e) {
			e.printStackTrace();
			System.out.println("Failed to parse server, exiting.");
			System.exit(0);
		}
		SocketAddress address = InetSocketAddress.createUnresolved(ip, port);

		MinecraftProtocol protocol = login(email, password);
		ClientSession client = ClientNetworkSessionFactory.factory().setRemoteSocketAddress(address)
				.setProtocol(protocol).setProxy(null).create();
		return new MinecraftClient(protocol, new SessionService(), client);
	}

	private static class LoginResult {
		final MinecraftProtocol protocol;
		final long expireTimeMs;

		LoginResult(MinecraftProtocol protocol, long expireTimeMs) {
			this.protocol = protocol;
			this.expireTimeMs = expireTimeMs;
		}
	}

	private static class Account {
		String emailHash;
		String passwordHash;
		String uuid;
		String username;
		String accessToken;
		long expireTimeMs;

		boolean isTokenValid() {
			return accessToken != null && expireTimeMs > System.currentTimeMillis();
		}
	}

	public static MinecraftProtocol loginUsingAccess(String accessToken, String uuid, String username) {
		return new MinecraftProtocol(new GameProfile(uuid, username), accessToken);
	}

	private static String hashSha256(String input) {
		try {
			MessageDigest md = MessageDigest.getInstance("SHA-256");
			return Base64.getEncoder().encodeToString(md.digest(input.getBytes(StandardCharsets.UTF_8)));
		} catch (Exception e) {
			throw new RuntimeException(e);
		}
	}

	private static String hashPassword(char[] password) {
		try {
			PBEKeySpec spec = new PBEKeySpec(password, SALT, 65536, 256);
			SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
			return Base64.getEncoder().encodeToString(f.generateSecret(spec).getEncoded());
		} catch (Exception e) {
			throw new RuntimeException(e);
		}
	}

	private static LoginResult loginWithCredentials(String email, String password) {
		try {
			SessionService service = new SessionService();
			service.setProxy(null);

			StepFullJavaSession.FullJavaSession session = MinecraftAuth.JAVA_CREDENTIALS_LOGIN.getFromInput(
					MinecraftAuth.createHttpClient(), new StepCredentialsMsaCode.MsaCredentials(email, password));

			StepMCProfile.MCProfile mcProfile = session.getMcProfile();
			GameProfile profile = new GameProfile(mcProfile.getId(), mcProfile.getName());
			System.out.println("Using username " + mcProfile.getName());
			service.fillProfileProperties(profile);

			long expireTimeMs = mcProfile.getMcToken().getExpireTimeMs();

			MinecraftProtocol protocol = new MinecraftProtocol(profile, mcProfile.getMcToken().getAccessToken());

			return new LoginResult(protocol, expireTimeMs);

		} catch (Exception e) {
			throw new RuntimeException("Credential login failed", e);
		}
	}

	public static MinecraftProtocol login(String email, String password) {

		String emailHash = hashSha256(email.toLowerCase());
		String passwordHash = hashPassword(password.toCharArray());

		Account acc = findAccount(emailHash, passwordHash);

		// Use cached token if valid
		if (acc != null && acc.isTokenValid()) {
			return loginUsingAccess(acc.accessToken, acc.uuid, acc.username);
		}

		// Otherwise login with credentials
		LoginResult result = loginWithCredentials(email, password);

		// Update storage
		Account updated = new Account();
		updated.emailHash = emailHash;
		updated.passwordHash = passwordHash;
		updated.uuid = result.protocol.getProfile().getId().toString();
		updated.username = result.protocol.getProfile().getName();
		updated.accessToken = result.protocol.getAccessToken();
		updated.expireTimeMs = result.expireTimeMs;

		saveAccount(updated);
		return result.protocol;
	}

	private static Account findAccount(String emailHash, String passwordHash) {
		for (Account a : ACCOUNTS) {
			if (a.emailHash.equals(emailHash) && a.passwordHash.equals(passwordHash)) {
				return a;
			}
		}
		return null;
	}

	private static void saveAccount(Account acc) {
		ACCOUNTS.removeIf(a -> a.emailHash.equals(acc.emailHash) && a.passwordHash.equals(acc.passwordHash));

		ACCOUNTS.add(acc);
		writeFile();
	}

	private static void writeFile() {
		JsonObject root = new JsonObject();
		root.add("accounts", GSON.toJsonTree(ACCOUNTS));

		try (Writer writer = Files.newBufferedWriter(FILE)) {
			GSON.toJson(root, writer);
		} catch (IOException e) {
			throw new RuntimeException("Failed to write accounts.json", e);
		}
	}

	public static class MinecraftClient {
		public final MinecraftProtocol minecraftProtocol;
		private final SessionService sessionService;
		private final ClientSession clientSession;

		public MinecraftClient(MinecraftProtocol minecraftProtocol, SessionService sessionService,
				ClientSession clientSession) {
			this.minecraftProtocol = minecraftProtocol;
			this.sessionService = sessionService;
			this.clientSession = clientSession;

			clientSession.addListener(new SessionAdapter() {
				@Override
				public void packetSent(Session session, Packet packet) {
					onPacketSent(packet);

				}

				@Override
				public void packetReceived(Session session, Packet packet) {
					try {
						onPacketReceive(packet);
					} catch (Exception e) {
						System.out.println("Exception in packet handling");
						e.printStackTrace();
					}
				}
			});
		}

		private volatile int teleportId = -1;
		private int entityId;

		public int tickCount;

		public void onTeleport(ClientboundPlayerPositionPacket packet) {

			double newX = packet.getPosition().getX();
			double newY = packet.getPosition().getY();
			double newZ = packet.getPosition().getZ();
			float newYaw = packet.getYRot();
			float newPitch = packet.getXRot();

			System.out.println("Teleported to: " + newX + " " + newY + " " + newZ);

			this.teleportId = packet.getId();
			sendPacket(new ServerboundAcceptTeleportationPacket(this.teleportId));
			sendPacket(new ServerboundMovePlayerPosRotPacket(false, false, newX, newY, newZ, newYaw, newPitch));
			sendPacket(new ServerboundPlayerInputPacket(false, false, false, false, false, false, false));

		}

		int packetCount = 0;

		public void onPacketReceive(Packet packet) {
			if (packet instanceof ClientboundLoginPacket) {
				this.entityId = ((ClientboundLoginPacket) packet).getEntityId();
				System.out.println("Client connected to server | Entity ID: " + this.entityId);
			} else if (packet instanceof ClientboundDisconnectPacket) {
				System.out.println("Disconnected | Reason: " + ((ClientboundDisconnectPacket) packet).getReason());
				try {
					Thread.sleep(4000);
				} catch (InterruptedException e) {
				}
				System.exit(0);

			} else if (packet instanceof ClientboundPlayerPositionPacket) {
				onTeleport((ClientboundPlayerPositionPacket) packet);

			} else if (packet instanceof ClientboundKeepAlivePacket) {
				sendPacket(new ServerboundKeepAlivePacket(((ClientboundKeepAlivePacket) packet).getPingId()));
			} else if (packet instanceof ClientboundPingPacket) {
				sendPacket(new ServerboundPongPacket(((ClientboundPingPacket) packet).getId()));
			} else if (packet instanceof ClientboundChunkBatchFinishedPacket) {
				sendPacket(new ServerboundChunkBatchReceivedPacket(
						((ClientboundChunkBatchFinishedPacket) packet).getBatchSize()));
			}

			packetCount++;
		}

		public void connect() {
			this.clientSession.connect();
		}

		public void disconnect(String reason) {
			this.clientSession.disconnect(reason);
		}

		public void onPacketSent(Packet packet) {
		}

		public void sendPacket(Packet packet) {

			clientSession.send(packet);
		}

		public void sendCommand(String command) {
			if (clientSession.isConnected()
					&& clientSession.getPacketProtocol().getInboundState().equals(ProtocolState.GAME)) {
				sendPacket(new ServerboundChatCommandPacket(command));
			}
		}

		public String getUsername() {
			return this.minecraftProtocol.getProfile().getName();
		}

		public MinecraftProtocol getMinecraftProtocol() {
			return minecraftProtocol;
		}

		public SessionService getSessionService() {
			return sessionService;
		}

		public ClientSession getClientSession() {
			return clientSession;
		}

		public int getEntityId() {
			return entityId;
		}

	}
	
	static {
		if (Files.exists(FILE)) {
			try (Reader reader = Files.newBufferedReader(FILE)) {
				JsonObject root = GSON.fromJson(reader, JsonObject.class);
				JsonArray arr = root.getAsJsonArray("accounts");
				if (arr != null) {
					for (JsonElement e : arr) {
						ACCOUNTS.add(GSON.fromJson(e, Account.class));
					}
				}
			} catch (Exception e) {
				throw new RuntimeException("Failed to load accounts.json", e);
			}
		}
	}

	public static void main(String[] args) {
		if (args.length != 3) {
			System.out.println("java -jar <jar>.jar email password afkLobbyInteger");
			return;
		}

		MinecraftClient bot = loginWithCredentials(args[0], args[1], "donutsmp.net:25565");
		bot.connect();

		new Thread(new Runnable() {

			@Override
			public void run() {
				try {
					Thread.sleep(10000L);
				} catch (InterruptedException e) {
					e.printStackTrace();
				}
				bot.sendCommand("afk " + args[2]);
				System.out.println("Running command afk " + args[2] + " to get player unstuck.");
				try {
					Thread.sleep(7000L);
				} catch (InterruptedException e) {
					// TODO Auto-generated catch block
					e.printStackTrace();
				}
				System.out.println("You are unstuck and in lobby afk " + args[2]);
				System.out.println("You may now close this.");
			}
		}).start();

	}

}
