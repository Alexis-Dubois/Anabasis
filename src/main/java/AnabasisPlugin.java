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
import java.awt.BorderLayout;
import java.beans.PropertyEditorSupport;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

import docking.ActionContext;
import docking.DialogComponentProvider;
import docking.action.DockingAction;
import docking.action.MenuData;
import ghidra.program.model.address.Address;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.framework.options.OptionType;
import ghidra.framework.options.Options;
import ghidra.MiscellaneousPluginPackage;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.Task;
import ghidra.util.task.TaskLauncher;
import ghidra.util.task.TaskMonitor;

//@formatter:off
@PluginInfo(
	status = PluginStatus.STABLE,
	packageName = MiscellaneousPluginPackage.NAME,
	category = PluginCategoryNames.ANALYSIS,
	shortDescription = "Recover function and variable names using Anabasis.",
	description = "Sends function decompilation to the Anabasis Python project and applies recovered function and variable names."
)
//@formatter:on
public class AnabasisPlugin extends ProgramPlugin {

	private static final String OPTIONS_NAME = "Anabasis";
	private static final String MODEL_OPTIONS_NAME = "Model";
	private static final String RENAME_OPTIONS_NAME = "Rename Behavior";
	private static final String PYTHON_ENTRY_POINT_OPTION = "Python entry point";
	private static final String COMPILER_OPTION = "Compiler";
	private static final String OPTIMIZATION_LEVEL_OPTION = "Optimization level";
	// Temporarily disabled because the current model does not reliably follow custom context.
	private static final boolean CUSTOM_PROMPT_ENABLED = false;
	private static final String CUSTOM_PROMPT_OPTION = "Additional prompt context";
	private static final String OVERWRITE_USER_DEFINED_OPTION =
		"Let Anabasis overwrite user's changes";
	private static final String BATCH_OPTIONS_NAME = "Anabasis Batch";
	private static final String BATCH_CHECKPOINT_OPTION = "Last completed function";
	private static final String CHANGED_BATCH_CHECKPOINT_OPTION = "Last changed function";
	private static final String HISTORY_OPTIONS_NAME = "Anabasis History";
	private static final String HISTORY_INITIALIZED_OPTION = "Snapshots Initialized";
	private static final String FUNCTION_SNAPSHOT_PREFIX = "Function ";
	private final AtomicBoolean modelTaskRunning = new AtomicBoolean();
	private final AtomicBoolean stopAfterCurrentFunction = new AtomicBoolean();

	public AnabasisPlugin(PluginTool tool) {
		super(tool);
		Options options = tool.getOptions(OPTIONS_NAME);
		List<String> existingOptionNames = options.getOptionNames();
		boolean hasLegacyPythonEntryPoint =
			existingOptionNames.contains(PYTHON_ENTRY_POINT_OPTION);
		boolean hasLegacyCompiler = existingOptionNames.contains(COMPILER_OPTION);
		boolean hasLegacyOptimizationLevel =
			existingOptionNames.contains(OPTIMIZATION_LEVEL_OPTION);
		boolean hasLegacyOverwriteUserDefined =
			existingOptionNames.contains(OVERWRITE_USER_DEFINED_OPTION);
		String legacyPythonEntryPoint =
			hasLegacyPythonEntryPoint ? options.getString(PYTHON_ENTRY_POINT_OPTION, "") : "";
		String legacyCompiler =
			hasLegacyCompiler ? options.getString(COMPILER_OPTION, "") : "";
		String legacyOptimizationLevel =
			hasLegacyOptimizationLevel ? options.getString(OPTIMIZATION_LEVEL_OPTION, "") : "";
		boolean legacyOverwriteUserDefined =
			hasLegacyOverwriteUserDefined &&
				options.getBoolean(OVERWRITE_USER_DEFINED_OPTION, false);

		Options modelOptions = options.getOptions(MODEL_OPTIONS_NAME);
		Options renameOptions = options.getOptions(RENAME_OPTIONS_NAME);
		boolean hasModelPythonEntryPoint =
			existingOptionNames.contains(MODEL_OPTIONS_NAME + Options.DELIMITER +
				PYTHON_ENTRY_POINT_OPTION);
		boolean hasModelCompiler = existingOptionNames.contains(
			MODEL_OPTIONS_NAME + Options.DELIMITER + COMPILER_OPTION);
		boolean hasModelOptimizationLevel = existingOptionNames.contains(
			MODEL_OPTIONS_NAME + Options.DELIMITER + OPTIMIZATION_LEVEL_OPTION);
		boolean hasRenameOverwriteUserDefined = existingOptionNames.contains(
			RENAME_OPTIONS_NAME + Options.DELIMITER + OVERWRITE_USER_DEFINED_OPTION);

		modelOptions.registerOption(PYTHON_ENTRY_POINT_OPTION, OptionType.STRING_TYPE, "", null,
			"Optional entry-point override; the bundled Python script is used by default.");
		modelOptions.registerOption(COMPILER_OPTION, OptionType.STRING_TYPE, "", null,
			"Compiler used to build the program (for example, gcc or clang); leave blank if unknown.");
		modelOptions.registerOption(OPTIMIZATION_LEVEL_OPTION, OptionType.STRING_TYPE, "", null,
			"Compiler optimization level (for example, O2 or Os); leave blank if unknown.");
		if (CUSTOM_PROMPT_ENABLED) {
			modelOptions.registerOption(CUSTOM_PROMPT_OPTION, OptionType.STRING_TYPE, "", null,
				"Optional context or instructions appended to each prompt. Keep it concise; longer " +
					"text increases prompt tokens and can increase inference time.",
				MultilineStringPropertyEditor::new);
		}
		renameOptions.registerOption(OVERWRITE_USER_DEFINED_OPTION, OptionType.BOOLEAN_TYPE, false, null,
			"Allow Anabasis to replace names marked User Defined in Ghidra.");

		if (hasLegacyPythonEntryPoint && !hasModelPythonEntryPoint) {
			modelOptions.setString(PYTHON_ENTRY_POINT_OPTION, legacyPythonEntryPoint);
		}
		if (hasLegacyCompiler && !hasModelCompiler) {
			modelOptions.setString(COMPILER_OPTION, legacyCompiler);
		}
		if (hasLegacyOptimizationLevel && !hasModelOptimizationLevel) {
			modelOptions.setString(OPTIMIZATION_LEVEL_OPTION, legacyOptimizationLevel);
		}
		if (hasLegacyOverwriteUserDefined && !hasRenameOverwriteUserDefined) {
			renameOptions.setBoolean(OVERWRITE_USER_DEFINED_OPTION,
				legacyOverwriteUserDefined);
		}
		for (String legacyOption : List.of(PYTHON_ENTRY_POINT_OPTION, COMPILER_OPTION,
				OPTIMIZATION_LEVEL_OPTION, OVERWRITE_USER_DEFINED_OPTION)) {
			if (existingOptionNames.contains(legacyOption)) {
				options.removeOption(legacyOption);
			}
		}

		DockingAction action = new DockingAction("Anabasis this function", getName()) {
			@Override
			public void actionPerformed(ActionContext context) {
				renameCurrentFunction();
			}
		};
		action.setMenuBarData(new MenuData(new String[] {
			"Tools", "Anabasis this function"
		}, null, "Anabasis", MenuData.NO_MNEMONIC, "01 This Function"));
		action.setHelpLocation(new ghidra.util.HelpLocation("anabasis", "HelpAnchor"));
		tool.addAction(action);

		DockingAction allFunctionsAction =
			new DockingAction("Anabasis all functions", getName()) {
				@Override
				public void actionPerformed(ActionContext context) {
					renameAllFunctions();
				}
			};
		allFunctionsAction.setMenuBarData(new MenuData(new String[] {
			"Tools", "Anabasis all functions"
		}, null, "Anabasis", MenuData.NO_MNEMONIC, "03 All Functions"));
		allFunctionsAction.setHelpLocation(new ghidra.util.HelpLocation("anabasis", "HelpAnchor"));
		tool.addAction(allFunctionsAction);

		DockingAction changedFunctionsAction =
			new DockingAction("Anabasis changed functions", getName()) {
				@Override
				public void actionPerformed(ActionContext context) {
					renameChangedFunctions();
				}
			};
		changedFunctionsAction.setMenuBarData(new MenuData(new String[] {
			"Tools", "Anabasis changed functions"
		}, null, "Anabasis", MenuData.NO_MNEMONIC, "02 Changed Functions"));
		changedFunctionsAction.setHelpLocation(
			new ghidra.util.HelpLocation("anabasis", "HelpAnchor"));
		tool.addAction(changedFunctionsAction);
	}

	private void renameCurrentFunction() {
		Program program = getCurrentProgram();
		if (program == null || getProgramLocation() == null) {
			Msg.showInfo(this, tool.getToolFrame(), "Anabasis",
				"Open a program and place the cursor inside a function.");
			return;
		}

		Function function = program.getFunctionManager()
				.getFunctionContaining(getProgramLocation().getAddress());
		if (function == null) {
			Msg.showInfo(this, tool.getToolFrame(), "Anabasis",
				"The current location is not inside a function.");
			return;
		}
		if (!startModelTask()) {
			return;
		}

		RenameFunctionTask task = new RenameFunctionTask(program, function);
		try {
			program.addConsumer(task);
			new TaskLauncher(task);
		}
		catch (RuntimeException e) {
			program.release(task);
			modelTaskRunning.set(false);
			Msg.showError(this, tool.getToolFrame(), "Anabasis",
				"Could not start the rename task: " + e.getMessage());
		}
	}

	private void renameAllFunctions() {
		renameFunctions(false);
	}

	private void renameChangedFunctions() {
		renameFunctions(true);
	}

	private void renameFunctions(boolean changedOnly) {
		Program program = getCurrentProgram();
		if (program == null) {
			Msg.showInfo(this, tool.getToolFrame(), "Anabasis", "Open a program first.");
			return;
		}
		if (!startModelTask()) {
			return;
		}
		stopAfterCurrentFunction.set(false);

		RenameAllFunctionsTask task = new RenameAllFunctionsTask(program, changedOnly);
		try {
			program.addConsumer(task);
			RenameAllFunctionsDialog dialog =
				new RenameAllFunctionsDialog(task, changedOnly);
			tool.showDialog(dialog);
			dialog.startTask();
		}
		catch (RuntimeException e) {
			program.release(task);
			stopAfterCurrentFunction.set(false);
			modelTaskRunning.set(false);
			Msg.showError(this, tool.getToolFrame(), "Anabasis",
				"Could not start the rename task: " + e.getMessage());
		}
	}

	private class RenameAllFunctionsDialog extends DialogComponentProvider {

		private final RenameAllFunctionsTask task;
		private final JButton stopButton;

		RenameAllFunctionsDialog(RenameAllFunctionsTask task, boolean changedOnly) {
			super(changedOnly ? "Anabasis changed functions"
					: "Anabasis all functions", false, true, true, true);
			this.task = task;

			JPanel panel = new JPanel(new BorderLayout());
			panel.add(new JLabel(
				""),
				BorderLayout.NORTH);
			addWorkPanel(panel);

			stopButton = new JButton("Apply Current Function and Stop");
			stopButton.addActionListener(event -> {
				this.task.requestStopAfterCurrentFunction();
				stopButton.setEnabled(false);
				setStatusText("Will stop after the current function is applied.");
			});
			addButton(stopButton);
			addCancelButton();
			setPreferredSize(900, 500);
			setHelpLocation(new ghidra.util.HelpLocation("anabasis", "HelpAnchor"));
		}

		void startTask() {
			executeProgressTask(task, 0);
		}

		@Override
		public void taskCompleted(Task completedTask) {
			super.taskCompleted(completedTask);
			close();
		}

		@Override
		public void taskCancelled(Task cancelledTask) {
			super.taskCancelled(cancelledTask);
			close();
		}
	}

	private static class MultilineStringPropertyEditor extends PropertyEditorSupport {

		private final JTextArea textArea = new JTextArea(8, 60);
		private final JScrollPane editorComponent = new JScrollPane(textArea);

		MultilineStringPropertyEditor() {
			textArea.setLineWrap(true);
			textArea.setWrapStyleWord(true);
			textArea.getDocument().addDocumentListener(new DocumentListener() {
				@Override
				public void insertUpdate(DocumentEvent event) {
					updateValue();
				}

				@Override
				public void removeUpdate(DocumentEvent event) {
					updateValue();
				}

				@Override
				public void changedUpdate(DocumentEvent event) {
					updateValue();
				}

				private void updateValue() {
					MultilineStringPropertyEditor.super.setValue(textArea.getText());
				}
			});
		}

		@Override
		public boolean supportsCustomEditor() {
			return true;
		}

		@Override
		public java.awt.Component getCustomEditor() {
			return editorComponent;
		}

		@Override
		public void setValue(Object value) {
			super.setValue(value);
			String text = value instanceof String ? (String) value : "";
			if (!text.equals(textArea.getText())) {
				textArea.setText(text);
			}
		}
	}

	private boolean startModelTask() {
		if (modelTaskRunning.compareAndSet(false, true)) {
			return true;
		}
		Msg.showInfo(this, tool.getToolFrame(), "Anabasis",
			"An Anabasis task is already running. Wait for it to finish before starting another.");
		return false;
	}

	private class RenameFunctionTask extends Task {

		private final Program program;
		private final Function function;

		RenameFunctionTask(Program program, Function function) {
			super("Anabasis this function", true, true, false);
			this.program = program;
			this.function = function;
		}

		@Override
		public void run(TaskMonitor monitor) {
			try {
				monitor.initialize(1);
				monitor.setMessage("Recording Anabasis symbol history...");
				initializeHistoryIfNeeded(program, getDefinedFunctions(program), monitor);
				monitor.setMessage("Preparing Anabasis Python runtime...");
				Options options = tool.getOptions(OPTIONS_NAME);
				Options modelOptions = options.getOptions(MODEL_OPTIONS_NAME);
				Options renameOptions = options.getOptions(RENAME_OPTIONS_NAME);
				String entryPointPath = modelOptions.getString(PYTHON_ENTRY_POINT_OPTION, "");
				String compiler = modelOptions.getString(COMPILER_OPTION, "");
				String optimizationLevel = modelOptions.getString(OPTIMIZATION_LEVEL_OPTION, "");
				String customPrompt = CUSTOM_PROMPT_ENABLED
						? modelOptions.getString(CUSTOM_PROMPT_OPTION, "")
						: "";
				boolean overwriteUserDefined =
					renameOptions.getBoolean(OVERWRITE_USER_DEFINED_OPTION, false);
				File entryPoint = entryPointPath.trim().isEmpty()
						? PythonVariableBridge.findBundledEntryPoint()
						: new File(entryPointPath);
				String pythonExecutable =
					PythonVariableBridge.resolvePythonExecutable(entryPoint, monitor);
				monitor.initialize(2);
				monitor.setMessage("Loading model and preparing function request...");

				DecompileResults decompilationResults = decompileFunction(monitor);
				String decompilation = decompilationResults.getDecompiledFunction().getC();
				Variable[] variables = getRenameVariables(function);
				List<InferredParameter> inferredParameters =
					getInferredParameters(function, decompilationResults, overwriteUserDefined);
				List<PythonVariableBridge.VariableInput> inputs =
					createVariableInputs(variables, inferredParameters, overwriteUserDefined);
				PythonVariableBridge.RenameResponse response = PythonVariableBridge.requestRenames(
					pythonExecutable, entryPoint, function, decompilation, inputs,
					compiler, optimizationLevel, customPrompt, overwriteUserDefined, monitor);
				monitor.checkCancelled();

				boolean renamedFunction =
					(overwriteUserDefined || !hasUserDefinedName(function)) &&
					response.functionName != null &&
					!response.functionName.equals(function.getName());
				int renamedVariables = applyResponse(program, function, variables,
					inferredParameters, response, overwriteUserDefined, monitor);
				monitor.setProgress(2);

				Msg.showInfo(AnabasisPlugin.this, tool.getToolFrame(),
					"Anabasis", (!renamedFunction
						? "Function name unchanged. "
						: "Function name: " + response.functionName + ". ") +
						"Renamed " + renamedVariables + " variable(s).");
			}
			catch (CancelledException e) {
				// Cancellation leaves the program unchanged if it occurs during the rename transaction.
			}
			catch (Exception e) {
				Msg.showError(AnabasisPlugin.this, tool.getToolFrame(),
					"Anabasis", e.getMessage() == null ? e.toString() : e.getMessage());
			}
			finally {
				program.release(this);
				modelTaskRunning.set(false);
			}
		}

		private DecompileResults decompileFunction(TaskMonitor monitor) throws Exception {
			DecompInterface decompiler = new DecompInterface();
			try {
				if (!decompiler.openProgram(program)) {
					throw new IllegalStateException("Could not initialize the Ghidra decompiler: " +
						decompiler.getLastMessage());
				}
				return AnabasisPlugin.this.decompileFunction(
					decompiler, function, monitor);
			}
			finally {
				decompiler.dispose();
			}
		}
	}

	private class RenameAllFunctionsTask extends Task {

		private final Program program;
		private final boolean changedOnly;

		RenameAllFunctionsTask(Program program, boolean changedOnly) {
			super(changedOnly ? "Anabasis changed functions"
					: "Anabasis all functions", true, true, false);
			this.program = program;
			this.changedOnly = changedOnly;
		}

		void requestStopAfterCurrentFunction() {
			stopAfterCurrentFunction.set(true);
		}

		@Override
		public void run(TaskMonitor monitor) {
			int completed = 0;
			int skipped = 0;
			int renamedFunctions = 0;
			int renamedVariables = 0;
			boolean stoppedEarly = false;
			try {
				List<Function> allFunctions = getDefinedFunctions(program);
				boolean historyInitialized =
					initializeHistoryIfNeeded(program, allFunctions, monitor);
				String savedCheckpoint = readBatchCheckpoint(program, changedOnly);
				if (allFunctions.isEmpty()) {
					if (!savedCheckpoint.isEmpty()) {
						clearBatchCheckpoint(program, changedOnly);
					}
					Msg.showInfo(AnabasisPlugin.this, tool.getToolFrame(),
						"Anabasis", "The current program has no defined functions.");
					return;
				}
				List<Function> candidates = changedOnly
						? getChangedFunctions(program, allFunctions, monitor)
						: allFunctions;
				List<Function> functions =
					getFunctionsAfterCheckpoint(program, candidates, savedCheckpoint);
				if (functions.isEmpty()) {
					clearBatchCheckpoint(program, changedOnly);
					String message;
					if (changedOnly && historyInitialized) {
						message = "Initial symbol baseline recorded. Later user-defined symbol " +
							"edits will be detected.";
					}
					else if (changedOnly) {
						message = "No user changes to function symbols were found.";
					}
					else {
						message = "All defined functions are already processed; saved progress " +
							"was cleared.";
					}
					Msg.showInfo(AnabasisPlugin.this, tool.getToolFrame(), "Anabasis",
						message);
					return;
				}

				int completedBeforeResume = candidates.size() - functions.size();
				monitor.initialize(candidates.size());
				monitor.setProgress(completedBeforeResume);
				monitor.setMessage(savedCheckpoint.isEmpty()
					? "Loading Anabasis model..."
					: "Resuming after " + savedCheckpoint + "; loading Anabasis model...");
				Options options = tool.getOptions(OPTIONS_NAME);
				Options modelOptions = options.getOptions(MODEL_OPTIONS_NAME);
				Options renameOptions = options.getOptions(RENAME_OPTIONS_NAME);
				String entryPointPath = modelOptions.getString(PYTHON_ENTRY_POINT_OPTION, "");
				String compiler = modelOptions.getString(COMPILER_OPTION, "");
				String optimizationLevel = modelOptions.getString(OPTIMIZATION_LEVEL_OPTION, "");
				String customPrompt = CUSTOM_PROMPT_ENABLED
						? modelOptions.getString(CUSTOM_PROMPT_OPTION, "")
						: "";
				boolean overwriteUserDefined =
					renameOptions.getBoolean(OVERWRITE_USER_DEFINED_OPTION, false);
				File entryPoint = entryPointPath.trim().isEmpty()
						? PythonVariableBridge.findBundledEntryPoint()
						: new File(entryPointPath);
				String pythonExecutable =
					PythonVariableBridge.resolvePythonExecutable(entryPoint, monitor);

				List<Double> firstResponseTimes = new ArrayList<>(3);
				double firstThreeAverage = 0;
				PythonVariableBridge.ModelSession modelSession =
					PythonVariableBridge.startModelSession(pythonExecutable, entryPoint, monitor);
				DecompInterface decompiler = new DecompInterface();
				try {
					if (!decompiler.openProgram(program)) {
						throw new IllegalStateException(
							"Could not initialize the Ghidra decompiler: " +
								decompiler.getLastMessage());
					}

					for (int i = 0; i < functions.size(); i++) {
						if (stopAfterCurrentFunction.getAndSet(false)) {
							stoppedEarly = true;
							break;
						}
						monitor.checkCancelled();
						Function function = functions.get(i);
						monitor.setMessage("Function " + (completedBeforeResume + i + 1) +
							" of " + allFunctions.size() + ": " + function.getName());
						boolean restartModel = false;
						try {
							DecompileResults decompilationResults;
							try {
								decompilationResults =
									decompileFunction(decompiler, function, monitor);
							}
							catch (IllegalStateException e) {
								skipped++;
								Msg.warn(AnabasisPlugin.this,
									"Skipping " + function.getName() + ": " + e.getMessage());
								saveBatchCheckpoint(program, function.getEntryPoint().toString(),
									changedOnly);
								continue;
							}

							String decompilation =
								decompilationResults.getDecompiledFunction().getC();
							Variable[] variables = getRenameVariables(function);
							List<InferredParameter> inferredParameters =
								getInferredParameters(function, decompilationResults,
									overwriteUserDefined);
							PythonVariableBridge.RenameResponse response =
								modelSession.requestRenames(function, decompilation,
									createVariableInputs(variables, inferredParameters,
										overwriteUserDefined), compiler, optimizationLevel,
									customPrompt, overwriteUserDefined, monitor);
							monitor.checkCancelled();

							double inferenceSeconds = response.inferenceSeconds;
							if (firstResponseTimes.size() < 3) {
								firstResponseTimes.add(inferenceSeconds);
								Msg.info(AnabasisPlugin.this,
									"Anabasis: model response " + firstResponseTimes.size() +
										" of 3 took " + formatSeconds(inferenceSeconds));
								if (firstResponseTimes.size() == 3) {
									firstThreeAverage = firstResponseTimes.stream()
											.mapToDouble(Double::doubleValue)
											.average()
											.orElseThrow(() -> new IllegalStateException(
												"No model response timings were recorded."));
									Msg.info(AnabasisPlugin.this,
										"Anabasis: average of first three model responses was " +
											formatSeconds(firstThreeAverage));
								}
							}
							else if (i + 1 < functions.size() &&
								inferenceSeconds > firstThreeAverage * 2) {
								restartModel = true;
								Msg.warn(AnabasisPlugin.this,
									"Model response for " + function.getName() + " took " +
										formatSeconds(inferenceSeconds) +
										", more than twice the initial average of " +
										formatSeconds(firstThreeAverage) +
										". Restarting Python after applying this function.");
							}

							boolean renamedFunction =
								(overwriteUserDefined || !hasUserDefinedName(function)) &&
								response.functionName != null &&
								!response.functionName.equals(function.getName());
							try {
								int functionVariableRenames = applyResponse(program, function,
									variables, inferredParameters, response, overwriteUserDefined,
									function.getEntryPoint().toString(),
									checkpointOption(changedOnly), monitor);
								renamedVariables += functionVariableRenames;
								if (renamedFunction) {
									renamedFunctions++;
								}
								completed++;
							}
							catch (CancelledException e) {
								throw e;
							}
							catch (Exception e) {
								skipped++;
								saveBatchCheckpoint(program, function.getEntryPoint().toString(),
									changedOnly);
								Msg.warn(AnabasisPlugin.this,
									"Could not apply names for " + function.getName() + ": " +
										(e.getMessage() == null ? e.toString() : e.getMessage()));
							}
						}
						catch (CancelledException e) {
							throw e;
						}
						catch (Exception e) {
							throw new IllegalStateException(
								"Failed while processing " + function.getName() + ": " +
									(e.getMessage() == null ? e.toString() : e.getMessage()),
								e);
						}
						finally {
							monitor.incrementProgress(1);
						}

						if (stopAfterCurrentFunction.getAndSet(false)) {
							stoppedEarly = true;
							break;
						}
						if (restartModel) {
							PythonVariableBridge.ModelSession previousSession = modelSession;
							modelSession = null;
							previousSession.close();
							monitor.setMessage("Restarting Python to clear GPU memory...");
							modelSession = PythonVariableBridge.startModelSession(
								pythonExecutable, entryPoint, monitor);
							firstResponseTimes.clear();
							firstThreeAverage = 0;
						}
					}

					if (!stoppedEarly) {
						clearBatchCheckpoint(program, changedOnly);
					}
				}
				finally {
					decompiler.dispose();
					if (modelSession != null) {
						if (monitor.isCancelled()) {
							try {
								modelSession.abort();
							}
							catch (IOException e) {
								Msg.warn(AnabasisPlugin.this,
									"Could not stop the Python server cleanly: " + e.getMessage());
							}
						}
						else {
							modelSession.close();
						}
					}
				}

				if (stoppedEarly) {
					Msg.showInfo(AnabasisPlugin.this, tool.getToolFrame(), "Anabasis",
						"Stopped after " + completed + " processed function(s). " +
							"Progress is saved in the program; run the batch action again to resume.");
				}
				else {
					Msg.showInfo(AnabasisPlugin.this, tool.getToolFrame(), "Anabasis",
						"Processed " + completed + " of " + functions.size() +
							" remaining function(s); renamed " + renamedFunctions +
							" function(s) and " + renamedVariables + " variable(s), skipped " +
							skipped + ".");
				}
			}
			catch (CancelledException e) {
				Msg.showInfo(AnabasisPlugin.this, tool.getToolFrame(), "Anabasis",
					"Cancelled after processing " + completed + " function(s). " +
						"Skipped " + skipped + "; completed changes and resume progress remain.");
			}
			catch (Exception e) {
				Msg.showError(AnabasisPlugin.this, tool.getToolFrame(), "Anabasis",
					e.getMessage() == null ? e.toString() : e.getMessage());
			}
			finally {
				program.release(this);
				stopAfterCurrentFunction.set(false);
				modelTaskRunning.set(false);
			}
		}
	}

	private List<Function> getDefinedFunctions(Program program) {
		List<Function> functions = new ArrayList<>();
		FunctionIterator iterator = program.getFunctionManager().getFunctions(true);
		while (iterator.hasNext()) {
			Function function = iterator.next();
			if (!function.isExternal()) {
				functions.add(function);
			}
		}
		return functions;
	}

	private boolean initializeHistoryIfNeeded(Program program, List<Function> functions,
			TaskMonitor monitor) throws CancelledException {
		Options history = program.getOptions(HISTORY_OPTIONS_NAME);
		if (history.getBoolean(HISTORY_INITIALIZED_OPTION, false)) {
			return false;
		}

		int transaction = program.startTransaction("Initialize Anabasis symbol history");
		boolean commit = false;
		try {
			monitor.initialize(functions.size());
			for (Function function : functions) {
				monitor.checkCancelled();
				monitor.setMessage("Recording initial symbol history for " +
					function.getName() + "...");
				if (!hasUserDefinedSymbols(function)) {
					history.setString(functionSnapshotOption(function),
						snapshotFunctionSymbols(function));
				}
				monitor.incrementProgress(1);
			}
			history.setBoolean(HISTORY_INITIALIZED_OPTION, true);
			commit = true;
			return true;
		}
		finally {
			program.endTransaction(transaction, commit);
		}
	}

	private List<Function> getChangedFunctions(Program program, List<Function> functions,
			TaskMonitor monitor) throws CancelledException {
		Options history = program.getOptions(HISTORY_OPTIONS_NAME);
		List<Function> changedFunctions = new ArrayList<>();
		monitor.initialize(functions.size());
		for (Function function : functions) {
			monitor.checkCancelled();
			String previousSnapshot =
				history.getString(functionSnapshotOption(function), "");
			if (previousSnapshot.isEmpty() ||
				!previousSnapshot.equals(snapshotFunctionSymbols(function))) {
				changedFunctions.add(function);
			}
			monitor.incrementProgress(1);
		}
		return changedFunctions;
	}

	private String functionSnapshotOption(Function function) {
		return FUNCTION_SNAPSHOT_PREFIX + function.getEntryPoint().toString();
	}

	private boolean hasUserDefinedSymbols(Function function) {
		if (function.getSymbol().getSource() == SourceType.USER_DEFINED ||
			function.getSignatureSource() == SourceType.USER_DEFINED) {
			return true;
		}
		for (Parameter parameter : function.getParameters()) {
			if (hasUserDefinedName(parameter)) {
				return true;
			}
		}
		for (Variable variable : function.getLocalVariables()) {
			if (hasUserDefinedName(variable)) {
				return true;
			}
		}
		return false;
	}

	private void saveFunctionSnapshot(Program program, Function function) {
		program.getOptions(HISTORY_OPTIONS_NAME)
				.setString(functionSnapshotOption(function), snapshotFunctionSymbols(function));
	}

	private String snapshotFunctionSymbols(Function function) {
		List<String> entries = new ArrayList<>();
		if (function.getSymbol().getSource() == SourceType.USER_DEFINED) {
			entries.add(snapshotEntry("function", function.getName()));
		}
		boolean userDefinedSignature =
			function.getSignatureSource() == SourceType.USER_DEFINED;
		if (userDefinedSignature) {
			entries.add(snapshotEntry("signature", function.getCallingConventionName(),
				Boolean.toString(function.hasVarArgs()),
				function.getReturn().getDataType().getDisplayName()));
		}
		for (Parameter parameter : function.getParameters()) {
			if (userDefinedSignature || hasUserDefinedName(parameter)) {
				entries.add(snapshotEntry("parameter", Integer.toString(parameter.getOrdinal()),
					parameter.getName(), variableDataType(parameter),
					parameter.getVariableStorage().toString()));
			}
		}
		for (Variable variable : function.getLocalVariables()) {
			if (hasUserDefinedName(variable)) {
				entries.add(snapshotEntry("local", variable.getName(), variableDataType(variable),
					variable.getVariableStorage().toString()));
			}
		}
		Collections.sort(entries);

		try {
			byte[] digest = MessageDigest.getInstance("SHA-256").digest(
				String.join("\n", entries).getBytes(StandardCharsets.UTF_8));
			char[] hex = "0123456789abcdef".toCharArray();
			StringBuilder snapshot = new StringBuilder(digest.length * 2);
			for (byte value : digest) {
				snapshot.append(hex[(value >>> 4) & 0x0f]);
				snapshot.append(hex[value & 0x0f]);
			}
			return snapshot.toString();
		}
		catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException("Could not calculate the Anabasis symbol snapshot.", e);
		}
	}

	private String snapshotEntry(String... fields) {
		StringBuilder entry = new StringBuilder();
		for (String field : fields) {
			String value = field == null ? "" : field;
			entry.append(value.length()).append(':').append(value);
		}
		return entry.toString();
	}

	private String variableDataType(Variable variable) {
		return variable.getDataType().getDisplayName();
	}

	private List<Function> getFunctionsAfterCheckpoint(Program program,
			List<Function> functions, String checkpoint) {
		Address checkpointAddress = null;
		if (!checkpoint.isEmpty()) {
			checkpointAddress = program.getAddressFactory().getAddress(checkpoint);
			if (checkpointAddress == null) {
				throw new IllegalStateException(
					"Saved Anabasis progress has an invalid function address: " + checkpoint);
			}
		}

		List<Function> remaining = new ArrayList<>();
		for (Function function : functions) {
			if (checkpointAddress == null ||
				function.getEntryPoint().compareTo(checkpointAddress) > 0) {
				remaining.add(function);
			}
		}
		return remaining;
	}

	private String readBatchCheckpoint(Program program, boolean changedOnly) {
		return program.getOptions(BATCH_OPTIONS_NAME)
				.getString(checkpointOption(changedOnly), "")
				.trim();
	}

	private void saveBatchCheckpoint(Program program, String address, boolean changedOnly) {
		int transaction = program.startTransaction("Save Anabasis batch progress");
		boolean commit = false;
		try {
			program.getOptions(BATCH_OPTIONS_NAME)
					.setString(checkpointOption(changedOnly), address);
			commit = true;
		}
		finally {
			program.endTransaction(transaction, commit);
		}
	}

	private void clearBatchCheckpoint(Program program, boolean changedOnly) {
		saveBatchCheckpoint(program, "", changedOnly);
	}

	private String checkpointOption(boolean changedOnly) {
		return changedOnly ? CHANGED_BATCH_CHECKPOINT_OPTION : BATCH_CHECKPOINT_OPTION;
	}

	private String formatSeconds(double seconds) {
		return String.format(Locale.ROOT, "%.2f seconds", seconds);
	}

	private Variable[] getRenameVariables(Function function) {
		Parameter[] parameters = function.getParameters();
		Variable[] localVariables = function.getLocalVariables();
		Variable[] variables = new Variable[parameters.length + localVariables.length];
		System.arraycopy(parameters, 0, variables, 0, parameters.length);
		System.arraycopy(localVariables, 0, variables, parameters.length, localVariables.length);
		return variables;
	}

	private List<InferredParameter> getInferredParameters(Function function,
			DecompileResults results, boolean overwriteUserDefined) {
		List<InferredParameter> inferredParameters = new ArrayList<>();
		if (function.getParameters().length != 0 ||
			function.getSignatureSource() == SourceType.USER_DEFINED) {
			return inferredParameters;
		}

		HighFunction highFunction = results.getHighFunction();
		if (highFunction == null) {
			throw new IllegalStateException("Ghidra did not provide parameter symbols for " +
				function.getName() + ".");
		}
		for (int i = 0; i < highFunction.getLocalSymbolMap().getNumParams(); i++) {
			HighSymbol parameter = highFunction.getLocalSymbolMap().getParamSymbol(i);
			if (parameter.isHiddenReturn()) {
				continue;
			}
			Symbol symbol = parameter.getSymbol();
			boolean userDefined = !overwriteUserDefined && symbol != null &&
				symbol.getSource() == SourceType.USER_DEFINED;
			inferredParameters.add(new InferredParameter(parameter.getName(),
				parameter.getDataType(), parameter.getStorage().toString(), userDefined));
		}
		return inferredParameters;
	}

	private List<PythonVariableBridge.VariableInput> createVariableInputs(Variable[] variables,
			List<InferredParameter> inferredParameters, boolean overwriteUserDefined) {
		List<PythonVariableBridge.VariableInput> inputs = new ArrayList<>();
		for (int i = 0; i < variables.length; i++) {
			Variable variable = variables[i];
			inputs.add(new PythonVariableBridge.VariableInput(Integer.toString(i),
				variable.getName(), variable.getDataType().getDisplayName(),
				variable.getVariableStorage().toString(), variable instanceof Parameter,
				!overwriteUserDefined && hasUserDefinedName(variable)));
		}
		for (int i = 0; i < inferredParameters.size(); i++) {
			InferredParameter parameter = inferredParameters.get(i);
			inputs.add(new PythonVariableBridge.VariableInput(
				Integer.toString(variables.length + i), parameter.name,
				parameter.dataType.getDisplayName(), parameter.storage, true,
				parameter.userDefined));
		}
		return inputs;
	}

	private boolean hasUserDefinedName(Function function) {
		return function.getSymbol().getSource() == SourceType.USER_DEFINED;
	}

	private boolean hasUserDefinedName(Variable variable) {
		return variable.getSymbol() != null &&
			variable.getSymbol().getSource() == SourceType.USER_DEFINED;
	}

	private int applyResponse(Program program, Function function, Variable[] variables,
			List<InferredParameter> inferredParameters,
			PythonVariableBridge.RenameResponse response, boolean overwriteUserDefined,
			TaskMonitor monitor)
			throws Exception {
		return applyResponse(program, function, variables, inferredParameters, response,
			overwriteUserDefined, null, null, monitor);
	}

	private int applyResponse(Program program, Function function, Variable[] variables,
			List<InferredParameter> inferredParameters,
			PythonVariableBridge.RenameResponse response, boolean overwriteUserDefined,
			String checkpointAddress, String checkpointOption, TaskMonitor monitor)
			throws Exception {
		String[] resolvedNames = resolveUniqueNames(variables, inferredParameters, response,
			overwriteUserDefined);
		int renamedVariables = 0;
		int transaction = program.startTransaction("Rename with Anabasis");
		boolean commit = false;
		try {
			monitor.checkCancelled();
			if ((overwriteUserDefined || !hasUserDefinedName(function)) &&
				response.functionName != null &&
				!response.functionName.equals(function.getName())) {
				function.setName(response.functionName, SourceType.ANALYSIS);
			}
			Set<String> temporaryUsedNames = new HashSet<>();
			for (Variable variable : variables) {
				temporaryUsedNames.add(variable.getName());
			}
			for (InferredParameter parameter : inferredParameters) {
				temporaryUsedNames.add(parameter.name);
			}
			Collections.addAll(temporaryUsedNames, resolvedNames);
			boolean[] variableRenames = new boolean[variables.length];
			for (int i = 0; i < variables.length; i++) {
				monitor.checkCancelled();
				if (!resolvedNames[i].equals(variables[i].getName())) {
					variableRenames[i] = true;
					String temporaryName = makeUniqueName("anabasis_tmp", temporaryUsedNames);
					temporaryUsedNames.add(temporaryName);
					variables[i].setName(temporaryName, SourceType.ANALYSIS);
				}
			}
			// Free names being vacated so swaps cannot collide midway through the transaction.
			for (int i = 0; i < variables.length; i++) {
				monitor.checkCancelled();
				if (variableRenames[i]) {
					variables[i].setName(resolvedNames[i], SourceType.ANALYSIS);
					renamedVariables++;
				}
			}
			List<String> inferredParameterNames = new ArrayList<>();
			int inferredParameterRenames = 0;
			for (int i = 0; i < inferredParameters.size(); i++) {
				InferredParameter parameter = inferredParameters.get(i);
				String newName = resolvedNames[variables.length + i];
				if (!newName.equals(parameter.name)) {
					inferredParameterRenames++;
				}
				inferredParameterNames.add(newName);
			}
			if (inferredParameterRenames > 0) {
				List<Variable> parameters = new ArrayList<>();
				for (int i = 0; i < inferredParameters.size(); i++) {
					InferredParameter parameter = inferredParameters.get(i);
					SourceType source = parameter.userDefined
							? SourceType.USER_DEFINED
							: SourceType.ANALYSIS;
					parameters.add(new ParameterImpl(inferredParameterNames.get(i),
						parameter.dataType.clone(program.getDataTypeManager()), program, source));
				}
				function.updateFunction(function.getCallingConventionName(), function.getReturn(),
					parameters, FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS, true,
					SourceType.ANALYSIS);
				renamedVariables += inferredParameterRenames;
			}
			saveFunctionSnapshot(program, function);
			if (checkpointAddress != null) {
				program.getOptions(BATCH_OPTIONS_NAME)
						.setString(checkpointOption, checkpointAddress);
			}
			commit = true;
		}
		finally {
			program.endTransaction(transaction, commit);
		}
		return renamedVariables;
	}

	private String[] resolveUniqueNames(Variable[] variables,
			List<InferredParameter> inferredParameters,
			PythonVariableBridge.RenameResponse response, boolean overwriteUserDefined) {
		int totalVariables = variables.length + inferredParameters.size();
		String[] names = new String[totalVariables];
		boolean[] suggestedNames = new boolean[totalVariables];
		Set<String> usedNames = new HashSet<>();

		for (Map.Entry<String, String> rename : response.renames.entrySet()) {
			int index = Integer.parseInt(rename.getKey());
			if (index < 0 || index >= totalVariables) {
				throw new IllegalArgumentException(
					"Python returned an unknown variable id: " + rename.getKey());
			}
		}

		for (int i = 0; i < totalVariables; i++) {
			boolean inferredParameter = i >= variables.length;
			String currentName = inferredParameter
					? inferredParameters.get(i - variables.length).name
					: variables[i].getName();
			boolean userDefined = inferredParameter
					? inferredParameters.get(i - variables.length).userDefined
					: hasUserDefinedName(variables[i]);
			String id = Integer.toString(i);

			if ((!overwriteUserDefined && userDefined) ||
				!response.renames.containsKey(id)) {
				names[i] = currentName;
				usedNames.add(currentName);
				continue;
			}

			String suggestedName = response.renames.get(id);
			if (suggestedName == null || suggestedName.trim().isEmpty()) {
				throw new IllegalArgumentException(inferredParameter
						? "Python returned an empty name for inferred parameter " + currentName
						: "Python returned an empty name for variable id " + id);
			}
			names[i] = suggestedName;
			if (suggestedName.equals(currentName)) {
				usedNames.add(currentName);
			}
			else {
				suggestedNames[i] = true;
			}
		}

		for (int i = 0; i < totalVariables; i++) {
			if (suggestedNames[i]) {
				names[i] = makeUniqueName(names[i], usedNames);
				usedNames.add(names[i]);
			}
		}
		return names;
	}

	private String makeUniqueName(String name, Set<String> usedNames) {
		if (!usedNames.contains(name)) {
			return name;
		}
		int suffix = 2;
		String candidate;
		do {
			candidate = name + suffix++;
		}
		while (usedNames.contains(candidate));
		return candidate;
	}

	private DecompileResults decompileFunction(DecompInterface decompiler, Function function,
			TaskMonitor monitor) throws CancelledException {
		DecompileResults results = decompiler.decompileFunction(function, 60, monitor);
		monitor.checkCancelled();
		if (results == null || !results.decompileCompleted() ||
			results.getDecompiledFunction() == null) {
			String error = results == null ? decompiler.getLastMessage()
					: results.getErrorMessage();
			throw new IllegalStateException("Could not decompile " + function.getName() + ": " +
				error);
		}
		return results;
	}

	private static final class InferredParameter {

		private final String name;
		private final DataType dataType;
		private final String storage;
		private final boolean userDefined;

		InferredParameter(String name, DataType dataType, String storage, boolean userDefined) {
			this.name = name;
			this.dataType = dataType;
			this.storage = storage;
			this.userDefined = userDefined;
		}
	}
}
