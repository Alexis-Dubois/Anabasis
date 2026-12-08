/*
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
import java.io.ByteArrayOutputStream;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.net.HttpURLConnection;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.annotations.SerializedName;

import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

final class PythonVariableBridge {

	private static final Gson GSON = new Gson();
	private static final String UV_VERSION = "0.13.10";
	private static final String PYTHON_VERSION = "3.11";
	private static final String UV_RELEASE_URL =
		"https://github.com/astral-sh/uv/releases/download/" + UV_VERSION + "/";

	private PythonVariableBridge() {
	}

	static File findBundledEntryPoint() throws IOException {
		if (PythonVariableBridge.class.getProtectionDomain().getCodeSource() == null) {
			throw new IOException("Could not determine the Anabasis extension location.");
		}
		URL location = PythonVariableBridge.class.getProtectionDomain().getCodeSource().getLocation();
		File codeLocation;
		try {
			codeLocation = new File(location.toURI());
		}
		catch (URISyntaxException e) {
			throw new IOException("Could not resolve the Anabasis extension location.", e);
		}

		File directory = codeLocation.isDirectory() ? codeLocation : codeLocation.getParentFile();
		for (File candidate = directory; candidate != null; candidate = candidate.getParentFile()) {
			File entryPoint = new File(new File(candidate, "python"), "rename.py");
			if (entryPoint.isFile()) {
				return entryPoint.getCanonicalFile();
			}
		}
		throw new IOException("Could not locate the bundled Python entry point relative to: " +
			codeLocation);
	}

	static String resolvePythonExecutable(File entryPoint, TaskMonitor monitor)
			throws IOException, CancelledException {
		if (!entryPoint.isFile()) {
			throw new IOException("Python entry point does not exist: " + entryPoint);
		}
		Path requirements = new File(entryPoint.getAbsoluteFile().getParentFile(),
			"requirements.txt").toPath();
		if (!Files.isRegularFile(requirements)) {
			File bundledEntryPoint = findBundledEntryPoint();
			requirements = new File(bundledEntryPoint.getParentFile(), "requirements.txt").toPath();
		}

		String userHome = System.getProperty("user.home");
		if (userHome == null || userHome.trim().isEmpty()) {
			throw new IOException("Could not determine the current user's home directory.");
		}
		Path runtimeRoot = Paths.get(userHome).resolve(".ghidra").resolve("anabasis");
		Path environment = runtimeRoot.resolve("python-" + PYTHON_VERSION);
		boolean windows = isWindows();
		Path pythonExecutable = environment.resolve(windows
			? Paths.get("Scripts", "python.exe")
			: Paths.get("bin", "python"));
		String requirementsHash = sha256(requirements);
		Path completionMarker = environment.resolve(".requirements-sha256");
		if (Files.isRegularFile(pythonExecutable) && Files.isRegularFile(completionMarker) &&
			requirementsHash.equals(new String(Files.readAllBytes(completionMarker),
				StandardCharsets.UTF_8).trim())) {
			return pythonExecutable.toString();
		}

		Files.createDirectories(runtimeRoot);
		monitor.initialize(4);
		monitor.setMessage("Preparing the Anabasis Python runtime (1/4): installing uv...");
		Path uv = installUv(runtimeRoot, monitor);
		monitor.incrementProgress(1);
		Path pythonInstallDir = runtimeRoot.resolve("managed-python");
		Path cacheDir = runtimeRoot.resolve("cache");
		Files.createDirectories(cacheDir);

		Map<String, String> environmentVariables = new LinkedHashMap<>();
		environmentVariables.put("UV_NO_CONFIG", "1");
		environmentVariables.put("UV_MANAGED_PYTHON", "1");
		environmentVariables.put("UV_PYTHON_INSTALL_DIR", pythonInstallDir.toString());
		environmentVariables.put("UV_CACHE_DIR", cacheDir.toString());

		runCommand(List.of(uv.toString(), "venv", "--python", PYTHON_VERSION, "--clear",
			environment.toString()), entryPoint.getAbsoluteFile().getParentFile().toPath(),
			environmentVariables,
			"Preparing the Anabasis Python runtime (2/4): downloading Python and creating the private environment...",
			monitor);
		monitor.incrementProgress(1);
		pythonExecutable = environment.resolve(windows
			? Paths.get("Scripts", "python.exe")
			: Paths.get("bin", "python"));
		runCommand(List.of(uv.toString(), "pip", "install", "--python",
			pythonExecutable.toString(), "--requirements", requirements.toString()),
			entryPoint.getAbsoluteFile().getParentFile().toPath(), environmentVariables,
			"Preparing the Anabasis Python runtime (3/4): installing pinned dependencies...",
			monitor);
		runCommand(List.of(uv.toString(), "pip", "check", "--python",
			pythonExecutable.toString()),
			entryPoint.getAbsoluteFile().getParentFile().toPath(), environmentVariables,
			"Preparing the Anabasis Python runtime (4/4): checking installed dependencies...",
			monitor);
		runCommand(List.of(pythonExecutable.toString(), "-c",
			"import numpy, packaging, torch, transformers, peft, accelerate, bitsandbytes"),
			entryPoint.getAbsoluteFile().getParentFile().toPath(), environmentVariables,
			"Preparing the Anabasis Python runtime (4/4): verifying Python imports...",
			monitor);
		monitor.incrementProgress(1);
		Files.write(completionMarker, requirementsHash.getBytes(StandardCharsets.UTF_8));
		return pythonExecutable.toString();
	}

	private static Path installUv(Path runtimeRoot, TaskMonitor monitor)
			throws IOException, CancelledException {
		String osName = System.getProperty("os.name", "").toLowerCase();
		String architecture = System.getProperty("os.arch", "").toLowerCase();
		if (!architecture.equals("amd64") && !architecture.equals("x86_64")) {
			throw new IOException("Anabasis runtime setup currently supports x86-64 only; found " +
				architecture + ".");
		}

		String archiveName;
		String expectedHash;
		boolean windows = osName.contains("win");
		if (windows) {
			archiveName = "uv-x86_64-pc-windows-msvc.zip";
			expectedHash = "297b3881fe1adfb922becc2c1613202abb41dc83ea5ff43d472aa087ca1f8683";
		}
		else if (osName.contains("linux")) {
			archiveName = "uv-x86_64-unknown-linux-gnu.tar.gz";
			expectedHash = "bf65ac1a0af10f92c522d91ac096c7c0a39657647b155577e7836c2cbbb4526c";
		}
		else {
			throw new IOException("Anabasis runtime setup currently supports 64-bit Windows " +
				"and Linux only; found " + System.getProperty("os.name") + ".");
		}

		Path uvDirectory = runtimeRoot.resolve("uv-" + UV_VERSION);
		Path executable = uvDirectory.resolve(windows ? "uv.exe" : "uv");
		if (Files.isRegularFile(executable) && Files.size(executable) > 0) {
			return executable;
		}
		Files.createDirectories(uvDirectory);
		Path archive = runtimeRoot.resolve(archiveName);
		Path temporary = runtimeRoot.resolve(archiveName + ".part");
		downloadVerified(new URL(UV_RELEASE_URL + archiveName), archive, temporary,
			expectedHash, monitor);
		try {
			if (windows) {
				extractUvZip(archive, executable);
			}
			else {
				extractUvTarGz(archive, executable);
				if (!executable.toFile().setExecutable(true)) {
					throw new IOException("Could not mark the managed uv binary executable.");
				}
			}
		}
		catch (IOException e) {
			Files.deleteIfExists(executable);
			throw e;
		}
		finally {
			Files.deleteIfExists(archive);
		}
		return executable;
	}

	private static void downloadVerified(URL url, Path destination, Path temporary,
			String expectedHash, TaskMonitor monitor) throws IOException, CancelledException {
		monitor.setMessage(
			"Preparing the Anabasis Python runtime (1/4): downloading the verified uv runtime manager...");
		monitor.checkCancelled();
		Files.deleteIfExists(temporary);
		HttpURLConnection connection = (HttpURLConnection) url.openConnection();
		connection.setConnectTimeout(15000);
		connection.setReadTimeout(30000);
		connection.setRequestProperty("User-Agent", "Anabasis-Ghidra-Plugin");
		boolean downloaded = false;
		try {
			MessageDigest digest = newSha256();
			try (InputStream input = connection.getInputStream();
					OutputStream output = Files.newOutputStream(temporary)) {
				byte[] buffer = new byte[16384];
				int count;
				while ((count = input.read(buffer)) != -1) {
					monitor.checkCancelled();
					digest.update(buffer, 0, count);
					output.write(buffer, 0, count);
				}
			}
			if (!expectedHash.equals(toHex(digest.digest()))) {
				throw new IOException("The downloaded uv archive failed its SHA-256 check.");
			}
			Files.move(temporary, destination, StandardCopyOption.REPLACE_EXISTING);
			downloaded = true;
		}
		finally {
			connection.disconnect();
			if (!downloaded) {
				Files.deleteIfExists(temporary);
			}
		}
	}

	private static void extractUvZip(Path archive, Path executable) throws IOException {
		try (ZipInputStream input = new ZipInputStream(Files.newInputStream(archive))) {
			ZipEntry entry;
			boolean extracted = false;
			while ((entry = input.getNextEntry()) != null) {
				String entryName = entry.getName();
				if (!entry.isDirectory() &&
					(entryName.equals("uv.exe") || entryName.endsWith("/uv.exe"))) {
					Files.copy(input, executable, StandardCopyOption.REPLACE_EXISTING);
					extracted = true;
					break;
				}
				input.closeEntry();
			}
			if (!extracted) {
				throw new IOException("The downloaded uv archive did not contain uv.exe.");
			}
		}
	}

	private static void extractUvTarGz(Path archive, Path executable) throws IOException {
		try (InputStream input = new GZIPInputStream(Files.newInputStream(archive))) {
			byte[] header = new byte[512];
			boolean extracted = false;
			while (readFully(input, header, 0, header.length)) {
				if (isZeroBlock(header)) {
					break;
				}
				String name = tarString(header, 0, 100);
				String prefix = tarString(header, 345, 155);
				if (!prefix.isEmpty()) {
					name = prefix + "/" + name;
				}
				long size = parseTarSize(header, 124, 12);
				int type = header[156] & 0xff;
				boolean regularFile = type == 0 || type == '0';
				if (regularFile && name.endsWith("/uv")) {
					try (OutputStream output = Files.newOutputStream(executable)) {
						copyExactly(input, output, size);
					}
					extracted = true;
				}
				else {
					skipExactly(input, size);
				}
				long padding = (512 - size % 512) % 512;
				skipExactly(input, padding);
			}
			if (!extracted) {
				throw new IOException("The downloaded uv archive did not contain the uv binary.");
			}
		}
	}

	private static boolean readFully(InputStream input, byte[] bytes, int offset, int length)
			throws IOException {
		int read = 0;
		while (read < length) {
			int count = input.read(bytes, offset + read, length - read);
			if (count < 0) {
				if (read == 0) {
					return false;
				}
				throw new IOException("The downloaded uv archive is truncated.");
			}
			read += count;
		}
		return true;
	}

	private static boolean isZeroBlock(byte[] bytes) {
		for (byte value : bytes) {
			if (value != 0) {
				return false;
			}
		}
		return true;
	}

	private static String tarString(byte[] header, int offset, int length) {
		int end = offset;
		while (end < offset + length && header[end] != 0) {
			end++;
		}
		return new String(header, offset, end - offset, StandardCharsets.UTF_8);
	}

	private static long parseTarSize(byte[] header, int offset, int length) throws IOException {
		String value = tarString(header, offset, length).trim();
		if (value.isEmpty()) {
			return 0;
		}
		try {
			return Long.parseLong(value, 8);
		}
		catch (NumberFormatException e) {
			throw new IOException("The downloaded uv archive has an invalid tar entry size.", e);
		}
	}

	private static void copyExactly(InputStream input, OutputStream output, long size)
			throws IOException {
		byte[] buffer = new byte[16384];
		long remaining = size;
		while (remaining > 0) {
			int count = input.read(buffer, 0, (int) Math.min(buffer.length, remaining));
			if (count < 0) {
				throw new IOException("The downloaded uv archive is truncated.");
			}
			output.write(buffer, 0, count);
			remaining -= count;
		}
	}

	private static void skipExactly(InputStream input, long size) throws IOException {
		long remaining = size;
		while (remaining > 0) {
			long skipped = input.skip(remaining);
			if (skipped == 0) {
				if (input.read() < 0) {
					throw new IOException("The downloaded uv archive is truncated.");
				}
				skipped = 1;
			}
			remaining -= skipped;
		}
	}

	private static void runCommand(List<String> command, Path workingDirectory,
			Map<String, String> environment, String status, TaskMonitor monitor)
			throws IOException, CancelledException {
		monitor.setMessage(status);
		monitor.checkCancelled();
		ProcessBuilder processBuilder = new ProcessBuilder(command);
		processBuilder.directory(workingDirectory.toFile());
		processBuilder.redirectErrorStream(true);
		processBuilder.environment().putAll(environment);
		Process process = processBuilder.start();
		StreamCollector output = new StreamCollector(process.getInputStream());
		output.start();
		try {
			String lastProgressLine = "";
			while (!process.waitFor(250, TimeUnit.MILLISECONDS)) {
				monitor.checkCancelled();
				lastProgressLine =
					updateProgressMessage(status, monitor, output, lastProgressLine);
			}
			output.join();
			updateProgressMessage(status, monitor, output, lastProgressLine);
			if (output.getFailure() != null) {
				throw output.getFailure();
			}
			if (process.exitValue() != 0) {
				String details = output.getText().trim();
				throw new IOException("Command failed with exit code " + process.exitValue() +
					(details.isEmpty() ? "." : ": " + details));
			}
		}
		catch (CancelledException e) {
			process.destroyForcibly();
			waitForProcess(process);
			throw e;
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			process.destroyForcibly();
			waitForProcess(process);
			throw new IOException("Interrupted while preparing the Anabasis Python runtime.", e);
		}
		finally {
			if (process.isAlive()) {
				process.destroyForcibly();
			}
		}
	}

	private static String updateProgressMessage(String status, TaskMonitor monitor,
			StreamCollector output, String previousLine) {
		String progressLine = output.getLatestLine();
		if (!progressLine.isEmpty() && !progressLine.equals(previousLine)) {
			String displayLine = progressLine.length() > 160
				? progressLine.substring(0, 157) + "..."
				: progressLine;
			monitor.setMessage(status + "\n" + displayLine);
			return progressLine;
		}
		return previousLine;
	}

	private static void waitForProcess(Process process) throws IOException {
		try {
			process.waitFor();
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new IOException("Interrupted while stopping Python runtime setup.", e);
		}
	}

	private static String sha256(Path file) throws IOException {
		MessageDigest digest = newSha256();
		try (InputStream input = Files.newInputStream(file)) {
			byte[] buffer = new byte[8192];
			int count;
			while ((count = input.read(buffer)) != -1) {
				digest.update(buffer, 0, count);
			}
		}
		return toHex(digest.digest());
	}

	private static MessageDigest newSha256() throws IOException {
		try {
			return MessageDigest.getInstance("SHA-256");
		}
		catch (NoSuchAlgorithmException e) {
			throw new IOException("SHA-256 is unavailable.", e);
		}
	}

	private static String toHex(byte[] bytes) {
		StringBuilder result = new StringBuilder(bytes.length * 2);
		for (byte value : bytes) {
			result.append(String.format("%02x", value & 0xff));
		}
		return result.toString();
	}

	private static boolean isWindows() {
		return System.getProperty("os.name", "").toLowerCase().contains("win");
	}

	private static void configureModelCache(ProcessBuilder processBuilder) throws IOException {
		String userHome = System.getProperty("user.home");
		if (userHome == null || userHome.trim().isEmpty()) {
			throw new IOException("Could not determine the current user's home directory.");
		}
		Path cache = Paths.get(userHome).resolve(".cache").resolve("anabasis-models");
		Files.createDirectories(cache);
		processBuilder.environment().put("HF_HOME", cache.toString());
	}

	static RenameResponse requestRenames(String pythonExecutable, File entryPoint,
			Function function, String decompilation, List<VariableInput> variables,
			String compiler, String optimizationLevel, String customPrompt,
			boolean overwriteUserDefined,
			TaskMonitor monitor)
			throws IOException, CancelledException {
		if (!entryPoint.isFile()) {
			throw new IOException("Python entry point does not exist: " + entryPoint);
		}

		Map<String, Object> request = createRequest(function, decompilation, variables, compiler,
			optimizationLevel, customPrompt, overwriteUserDefined);
		byte[] requestBytes = GSON.toJson(request).getBytes(StandardCharsets.UTF_8);

		ProcessBuilder processBuilder = new ProcessBuilder(pythonExecutable,
			entryPoint.getAbsolutePath());
		processBuilder.directory(entryPoint.getAbsoluteFile().getParentFile());
		configureModelCache(processBuilder);
		Process process = processBuilder.start();
		StreamCollector stdout = new StreamCollector(process.getInputStream());
		StreamCollector stderr = new StreamCollector(process.getErrorStream());
		stdout.start();
		stderr.start();

		try {
			try (OutputStream stdin = process.getOutputStream()) {
				stdin.write(requestBytes);
			}

			String lastObservedLine = "";
			while (!process.waitFor(100, TimeUnit.MILLISECONDS)) {
				monitor.checkCancelled();
				String latestLine = stdout.getLatestLine();
				if (!latestLine.isEmpty() && !latestLine.equals(lastObservedLine)) {
					updateTokenProgress(latestLine, function.getName(), monitor, true);
					lastObservedLine = latestLine;
				}
			}
			joinCollector(stdout);
			joinCollector(stderr);

			if (stdout.getFailure() != null) {
				throw stdout.getFailure();
			}
			if (stderr.getFailure() != null) {
				throw stderr.getFailure();
			}
			String output = stdout.getText();
			String lastProgressEvent = findLastTokenProgressEvent(output);
			if (!lastProgressEvent.isEmpty()) {
				updateTokenProgress(lastProgressEvent, function.getName(), monitor, true);
			}
			if (process.exitValue() != 0) {
				throw new IOException("Python process exited with code " + process.exitValue() +
					": " + stderr.getText().trim());
			}
			return parseResponse(extractResponseLine(output));
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new IOException("Interrupted while waiting for the Python process.", e);
		}
		finally {
			if (process.isAlive()) {
				process.destroyForcibly();
			}
		}
	}

	static ModelSession startModelSession(String pythonExecutable, File entryPoint,
			TaskMonitor monitor) throws IOException, CancelledException {
		if (!entryPoint.isFile()) {
			throw new IOException("Python entry point does not exist: " + entryPoint);
		}
		ProcessBuilder processBuilder = new ProcessBuilder(pythonExecutable,
			entryPoint.getAbsolutePath(), "--server");
		processBuilder.directory(entryPoint.getAbsoluteFile().getParentFile());
		configureModelCache(processBuilder);
		ModelSession session = new ModelSession(processBuilder.start());
		try {
			session.awaitReady(monitor);
			return session;
		}
		catch (IOException | CancelledException e) {
			try {
				session.abort();
			}
			catch (IOException cleanupFailure) {
				e.addSuppressed(cleanupFailure);
			}
			throw e;
		}
	}

	private static Map<String, Object> createRequest(Function function, String decompilation,
			List<VariableInput> variables, String compiler, String optimizationLevel,
			String customPrompt, boolean overwriteUserDefined) {
		Map<String, Object> request = new LinkedHashMap<>();
		request.put("version", 1);
		Map<String, Object> functionData = new LinkedHashMap<>();
		functionData.put("name", function.getName());
		functionData.put("entry", function.getEntryPoint().toString());
		functionData.put("decompilation", decompilation);
		functionData.put("user_defined",
			!overwriteUserDefined &&
				function.getSymbol().getSource() == SourceType.USER_DEFINED);
		request.put("function", functionData);
		request.put("variables", variables);
		request.put("compiler", compiler);
		request.put("opt", optimizationLevel);
		request.put("custom_prompt", customPrompt);
		return request;
	}

	private static void joinCollector(StreamCollector collector) throws InterruptedException {
		collector.join();
	}

	private static RenameResponse parseResponse(String output) throws IOException {
		JsonElement response;
		try {
			response = JsonParser.parseString(output);
		}
		catch (RuntimeException e) {
			throw new IOException("Python returned invalid JSON: " + e.getMessage(), e);
		}
		if (!response.isJsonObject()) {
			throw new IOException("Python response must be a JSON object.");
		}
		JsonElement renamesElement = response.getAsJsonObject().get("renames");
		if (renamesElement == null || !renamesElement.isJsonArray()) {
			throw new IOException("Python response must contain a 'renames' array.");
		}

		String functionName = null;
		JsonElement functionNameElement = response.getAsJsonObject().get("function_name");
		if (functionNameElement != null && !functionNameElement.isJsonNull()) {
			if (!functionNameElement.isJsonPrimitive() ||
				!functionNameElement.getAsJsonPrimitive().isString()) {
				throw new IOException("Python response field 'function_name' must be a string.");
			}
			functionName = functionNameElement.getAsString();
			if (functionName.trim().isEmpty()) {
				throw new IOException("Python response field 'function_name' must not be empty.");
			}
		}

		Double inferenceSeconds = null;
		JsonElement inferenceElement = response.getAsJsonObject().get("inference_seconds");
		if (inferenceElement != null && !inferenceElement.isJsonNull()) {
			if (!inferenceElement.isJsonPrimitive() ||
				!inferenceElement.getAsJsonPrimitive().isNumber()) {
				throw new IOException(
					"Python response field 'inference_seconds' must be a number.");
			}
			inferenceSeconds = inferenceElement.getAsDouble();
			if (!Double.isFinite(inferenceSeconds) || inferenceSeconds < 0) {
				throw new IOException(
					"Python response field 'inference_seconds' must be finite and non-negative.");
			}
		}

		Map<String, String> renames = new LinkedHashMap<>();
		JsonArray renamesArray = renamesElement.getAsJsonArray();
		for (JsonElement element : renamesArray) {
			if (!element.isJsonObject()) {
				throw new IOException("Each item in 'renames' must be a JSON object.");
			}
			JsonObject rename = element.getAsJsonObject();
			JsonElement id = rename.get("id");
			JsonElement name = rename.get("name");
			if (id == null || !id.isJsonPrimitive() || !id.getAsJsonPrimitive().isString() ||
				name == null || !name.isJsonPrimitive() || !name.getAsJsonPrimitive().isString()) {
				throw new IOException("Each rename must contain string 'id' and 'name' fields.");
			}
			String idValue = id.getAsString();
			String nameValue = name.getAsString();
			if (renames.put(idValue, nameValue) != null) {
				throw new IOException("Python returned duplicate variable id: " + idValue);
			}
		}
		return new RenameResponse(functionName, inferenceSeconds, renames);
	}

	private static boolean updateTokenProgress(String line, String functionName,
			TaskMonitor monitor) throws IOException {
		return updateTokenProgress(line, functionName, monitor, false);
	}

	private static boolean updateTokenProgress(String line, String functionName,
			TaskMonitor monitor, boolean markModelLoaded) throws IOException {
		JsonElement event;
		try {
			event = JsonParser.parseString(line);
		}
		catch (RuntimeException e) {
			return false;
		}
		if (!event.isJsonObject()) {
			return false;
		}

		JsonObject progress = event.getAsJsonObject();
		JsonElement eventName = progress.get("event");
		if (eventName == null) {
			return false;
		}
		if (!eventName.isJsonPrimitive() ||
			!eventName.getAsJsonPrimitive().isString()) {
			throw new IOException("Python progress event must have a string 'event' field.");
		}
		if (!"token_progress".equals(eventName.getAsString())) {
			return false;
		}

		long promptTokens = readTokenCount(progress, "prompt_tokens");
		JsonElement customPromptTokensElement = progress.get("custom_prompt_tokens");
		Long customPromptTokens = customPromptTokensElement == null
				? null
				: readTokenCount(progress, "custom_prompt_tokens");
		if (markModelLoaded) {
			monitor.setProgress(1);
		}
		monitor.setMessage("Function " + functionName + ": prompt contains " + promptTokens +
			" tokens" + (customPromptTokens != null && customPromptTokens > 0
				? " (custom context: +" + customPromptTokens + " tokens)"
				: "") + ".");
		return true;
	}

	private static long readTokenCount(JsonObject progress, String field) throws IOException {
		JsonElement value = progress.get(field);
		if (value == null || !value.isJsonPrimitive() ||
			!value.getAsJsonPrimitive().isNumber()) {
			throw new IOException("Python token progress event must contain numeric '" +
				field + "'.");
		}
		try {
			long count = value.getAsLong();
			if (count < 0) {
				throw new IOException("Python token progress '" + field + "' cannot be negative.");
			}
			return count;
		}
		catch (NumberFormatException e) {
			throw new IOException("Python token progress '" + field + "' must be an integer.", e);
		}
	}

	private static String findLastTokenProgressEvent(String output) throws IOException {
		String latest = "";
		for (String line : output.split("\\R")) {
			if (isTokenProgressEvent(line)) {
				latest = line;
			}
		}
		return latest;
	}

	private static String extractResponseLine(String output) throws IOException {
		String responseLine = null;
		for (String line : output.split("\\R")) {
			if (line.trim().isEmpty() || isTokenProgressEvent(line)) {
				continue;
			}
			if (responseLine != null) {
				throw new IOException(
					"Python process wrote unexpected output to standard output.");
			}
			responseLine = line;
		}
		if (responseLine == null) {
			throw new IOException("Python process did not return a response.");
		}
		return responseLine;
	}

	private static boolean isTokenProgressEvent(String line) throws IOException {
		JsonElement event;
		try {
			event = JsonParser.parseString(line);
		}
		catch (RuntimeException e) {
			return false;
		}
		if (!event.isJsonObject()) {
			return false;
		}
		JsonElement eventName = event.getAsJsonObject().get("event");
		if (eventName == null) {
			return false;
		}
		if (!eventName.isJsonPrimitive() ||
			!eventName.getAsJsonPrimitive().isString()) {
			throw new IOException("Python progress event must have a string 'event' field.");
		}
		return "token_progress".equals(eventName.getAsString());
	}

	static final class RenameResponse {
		final String functionName;
		final Double inferenceSeconds;
		final Map<String, String> renames;

		RenameResponse(String functionName, Double inferenceSeconds, Map<String, String> renames) {
			this.functionName = functionName;
			this.inferenceSeconds = inferenceSeconds;
			this.renames = renames;
		}
	}

	static final class ModelSession implements AutoCloseable {

		private final Process process;
		private final BufferedWriter stdin;
		private final BlockingQueue<LineResult> stdoutLines = new LinkedBlockingQueue<>();
		private final LineReader stdout;
		private final StreamCollector stderr;

		ModelSession(Process process) throws IOException {
			this.process = process;
			stdin = new BufferedWriter(
				new OutputStreamWriter(process.getOutputStream(), StandardCharsets.UTF_8));
			stdout = new LineReader(process.getInputStream(), stdoutLines);
			stderr = new StreamCollector(process.getErrorStream());
			stdout.start();
			stderr.start();
		}

		RenameResponse requestRenames(Function function, String decompilation,
				List<VariableInput> variables, String compiler, String optimizationLevel,
				String customPrompt, boolean overwriteUserDefined, TaskMonitor monitor)
				throws IOException, CancelledException {
			Map<String, Object> request = createRequest(function, decompilation, variables,
				compiler, optimizationLevel, customPrompt, overwriteUserDefined);
			stdin.write(GSON.toJson(request));
			stdin.newLine();
			stdin.flush();
			RenameResponse response = parseResponse(awaitResponseLine(monitor, function.getName()));
			if (response.inferenceSeconds == null) {
				throw new IOException(
					"Python server response is missing 'inference_seconds'.");
			}
			return response;
		}

		private void awaitReady(TaskMonitor monitor) throws IOException, CancelledException {
			String line = awaitLine(monitor);
			JsonElement response;
			try {
				response = JsonParser.parseString(line);
			}
			catch (RuntimeException e) {
				throw new IOException("Python server returned invalid startup JSON.", e);
			}
			if (!response.isJsonObject()) {
				throw new IOException("Python server returned an invalid startup message.");
			}
			JsonElement ready = response.getAsJsonObject().get("ready");
			if (ready == null || !ready.isJsonPrimitive() ||
				!ready.getAsJsonPrimitive().isBoolean() || !ready.getAsBoolean()) {
				throw new IOException("Python server did not signal that the model is ready.");
			}
		}

		private String awaitLine(TaskMonitor monitor) throws IOException, CancelledException {
			while (true) {
				monitor.checkCancelled();
				LineResult result;
				try {
					result = stdoutLines.poll(100, TimeUnit.MILLISECONDS);
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
					throw new IOException("Interrupted while waiting for the Python server.", e);
				}
				if (result != null) {
					if (result.failure != null) {
						throw result.failure;
					}
					if (!result.endOfStream) {
						return result.line;
					}
					throw pythonExitException();
				}
				if (!process.isAlive()) {
					throw pythonExitException();
				}
			}
		}

		private String awaitResponseLine(TaskMonitor monitor, String functionName)
				throws IOException, CancelledException {
			while (true) {
				String line = awaitLine(monitor);
				if (!updateTokenProgress(line, functionName, monitor)) {
					return line;
				}
			}
		}

		private IOException pythonExitException() {
			try {
				if (!process.waitFor(5, TimeUnit.SECONDS)) {
					process.destroyForcibly();
					process.waitFor();
				}
				stdout.join();
				stderr.join();
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				return new IOException("Interrupted while collecting Python server output.", e);
			}
			return new IOException("Python server exited with code " + process.exitValue() +
				": " + stderr.getText().trim());
		}

		void abort() throws IOException {
			IOException failure = null;
			try {
				stdin.close();
			}
			catch (IOException e) {
				failure = e;
			}
			process.destroyForcibly();
			waitForExit();
			if (failure != null) {
				throw failure;
			}
		}

		@Override
		public void close() throws IOException {
			IOException failure = null;
			try {
				stdin.close();
			}
			catch (IOException e) {
				failure = e;
			}
			try {
				if (!process.waitFor(5, TimeUnit.SECONDS)) {
					process.destroyForcibly();
					process.waitFor();
				}
				stdout.join();
				stderr.join();
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				throw new IOException("Interrupted while closing the Python server.", e);
			}
			if (failure != null) {
				throw failure;
			}
			if (stderr.getFailure() != null) {
				throw stderr.getFailure();
			}
			if (process.exitValue() != 0) {
				throw new IOException("Python server exited with code " + process.exitValue() +
					": " + stderr.getText().trim());
			}
		}

		private void waitForExit() throws IOException {
			try {
				process.waitFor();
				stdout.join();
				stderr.join();
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				throw new IOException("Interrupted while stopping the Python server.", e);
			}
		}
	}

	static final class VariableInput {
		final String id;
		final String name;
		final String dataType;
		final String storage;
		final boolean parameter;
		@SerializedName("user_defined")
		final boolean userDefined;

		VariableInput(String id, String name, String dataType, String storage,
				boolean parameter, boolean userDefined) {
			this.id = id;
			this.name = name;
			this.dataType = dataType;
			this.storage = storage;
			this.parameter = parameter;
			this.userDefined = userDefined;
		}
	}

	private static final class LineResult {
		private final String line;
		private final IOException failure;
		private final boolean endOfStream;

		LineResult(String line, IOException failure, boolean endOfStream) {
			this.line = line;
			this.failure = failure;
			this.endOfStream = endOfStream;
		}
	}

	private static final class LineReader extends Thread {

		private final java.io.InputStream input;
		private final BlockingQueue<LineResult> lines;

		LineReader(java.io.InputStream input, BlockingQueue<LineResult> lines) {
			this.input = input;
			this.lines = lines;
			setDaemon(true);
		}

		@Override
		public void run() {
			try (BufferedReader reader =
					new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8))) {
				String line;
				while ((line = reader.readLine()) != null) {
					lines.offer(new LineResult(line, null, false));
				}
				lines.offer(new LineResult(null, null, true));
			}
			catch (IOException e) {
				lines.offer(new LineResult(null, e, false));
			}
		}
	}

	private static final class StreamCollector extends Thread {

		private final java.io.InputStream input;
		private final ByteArrayOutputStream output = new ByteArrayOutputStream();
		private volatile String latestLine = "";
		private IOException failure;

		StreamCollector(java.io.InputStream input) {
			this.input = input;
			setDaemon(true);
		}

		@Override
		public void run() {
			ByteArrayOutputStream currentLine = new ByteArrayOutputStream();
			byte[] buffer = new byte[4096];
			boolean previousWasCarriageReturn = false;
			try {
				int count;
				while ((count = input.read(buffer)) != -1) {
					output.write(buffer, 0, count);
					for (int i = 0; i < count; i++) {
						byte value = buffer[i];
						if (value == '\r' || (value == '\n' && !previousWasCarriageReturn)) {
							latestLine =
								new String(currentLine.toByteArray(), StandardCharsets.UTF_8).trim();
							currentLine.reset();
						}
						else if (value != '\n') {
							currentLine.write(value);
						}
						previousWasCarriageReturn = value == '\r';
					}
				}
				if (currentLine.size() > 0) {
					latestLine =
						new String(currentLine.toByteArray(), StandardCharsets.UTF_8).trim();
				}
			}
			catch (IOException e) {
				failure = e;
			}
		}

		String getLatestLine() {
			return latestLine;
		}

		String getText() {
			return new String(output.toByteArray(), StandardCharsets.UTF_8);
		}

		IOException getFailure() {
			return failure;
		}
	}
}
